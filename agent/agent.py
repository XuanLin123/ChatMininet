import asyncio
import os
import pathlib
import sys

from dotenv import load_dotenv
from google.adk import Agent
from google.adk.code_executors import UnsafeLocalCodeExecutor
from google.adk.skills import load_skill_from_dir
from google.adk.tools import skill_toolset
from google.adk.tools.mcp_tool import McpToolset, StdioConnectionParams
from mcp import StdioServerParameters

AGENT_DIR = pathlib.Path(__file__).resolve().parent
load_dotenv(AGENT_DIR / ".env")

# ---------------------------------------------------------------- Skills
# code_executor 只交給 SkillToolset，僅用來執行 skills/*/scripts 內的腳本；
# 不掛在 Agent 上，避免模型自行產生任意程式碼並在本機執行。
SKILLS_DIR = AGENT_DIR / "skills"
network_skill  = load_skill_from_dir(SKILLS_DIR / "network-skill")
security_skill = load_skill_from_dir(SKILLS_DIR / "security-skill")  # 純知識：攻防判讀與回應政策

all_skill_toolset = skill_toolset.SkillToolset(
    skills = [network_skill, security_skill],
    code_executor = UnsafeLocalCodeExecutor(timeout_seconds = 600)  # LAMP 建置最久約 3 x 180 秒
)

# ---------------------------------------------------------------- MCP servers
# 每個 server 以 stdio 子程序啟動，使用與 agent 相同的 Python 環境。
MCP_DIR = AGENT_DIR / "MCPserver"
MCP_SERVERS = ["Monitor_server.py", "Telegram_server.py", "Ngrok_server.py"]

def _mcp_toolset(script: str) -> McpToolset:
    return McpToolset(
        connection_params = StdioConnectionParams(
            server_params = StdioServerParameters(
                command = sys.executable,
                args = [str(MCP_DIR / script)],
                cwd = str(MCP_DIR),
            ),
            timeout = 30,
        )
    )

mcp_toolsets = [_mcp_toolset(s) for s in MCP_SERVERS]

# ---------------------------------------------------------------- Agent
# instruction = 每次呼叫模型時一起送出的 system prompt（agent 的角色與行為規則）。
# 回覆語言可在 .env 設 AGENT_REPLY_LANGUAGE（例如 "Traditional Chinese"），預設英文。
REPLY_LANGUAGE = os.getenv("AGENT_REPLY_LANGUAGE", "English")

INSTRUCTION = (
    "You are a network assistant for a Mininet/Containernet SDN lab. "
    "Use the network skill to inspect and change the emulated network, "
    "and the monitor / Telegram / ngrok tools for attack detection, banning IPs and notifications. "
    "For any question about the network (nodes, IPs, ping, adding hosts/links, servers): "
    "call load_skill with skill_name='network-skill', then run the matching script with run_skill_script. "
    "Do not stop after list_skills or load_skill; keep calling tools until you have the answer. "
    f"Always finish with a final text reply to the user, written in {REPLY_LANGUAGE}. "
    "Only report actions that a tool actually executed successfully."
)


def build_agent(model):
    """以指定模型建立 Agent（model 可為 Gemini 字串，或 LiteLlm 物件接 Claude 等）。"""
    return Agent(model=model, name="general_assistant",
                 instruction=INSTRUCTION, tools=[all_skill_toolset, *mcp_toolsets])


def _candidates():
    """列出 .env 中「有 key、模型正確」而可用的模型。回傳 [(label, model_for_agent, model_id), ...]。"""
    cands = []
    if os.getenv("ANTHROPIC_API_KEY", "").strip():   # 有 Anthropic key → 兩個 Claude 選項
        try:
            from google.adk.models.lite_llm import LiteLlm
            for mid, label in (("claude-haiku-5-5", "Claude Haiku 5.5"),
                               ("claude-sonnet-5-5", "Claude Sonnet 5.5")):
                cands.append((label, LiteLlm(model=f"anthropic/{mid}"), mid))
        except Exception as e:
            print(f"[WARN] 無法載入 LiteLlm（Claude 選項略過）：{e}", file=sys.stderr)
    gem_model = os.getenv("AGENT_MODEL", "gemini-2.5-flash").strip()
    if os.getenv("GEMINI_API_KEY", "").strip() and gem_model:   # 有 Gemini key → Gemini 選項
        cands.append((f"Gemini ({gem_model})", gem_model, gem_model))
    if not cands:   # 都沒有 key：仍以 Gemini 預設讓程式可建立（實際呼叫才會報缺 key）
        cands.append((f"Gemini ({gem_model})", gem_model, gem_model))
    return cands


CANDIDATES = _candidates()
# 模組層級的 root_agent 用第一個候選（供匯入/測試使用）；main() 會依選擇重建實際使用的 agent。
root_agent = build_agent(CANDIDATES[0][1])


# ---------------------------------------------------------------- 終端機 / webhook 對話迴圈
# 互動終端 (TTY)：彩色輸出。
# 非 TTY（例如 scripts/webhook_server.py 以 pipe 啟動）：無顏色，每輪回覆包在
#   [REPLY_BEGIN] ... [REPLY_END] 之間，供 webhook 擷取。
APP_NAME, USER_ID, SESSION_ID = "ChatMininet_assistant", "user_admin", "user_session"
INTERACTIVE = sys.stdin.isatty() and sys.stdout.isatty()


class Color:
    PURPLE = '\033[95m' if INTERACTIVE else ''
    CYAN = '\033[96m' if INTERACTIVE else ''
    DARKCYAN = '\033[36m' if INTERACTIVE else ''
    GREEN = '\033[92m' if INTERACTIVE else ''
    YELLOW = '\033[93m' if INTERACTIVE else ''
    RED = '\033[91m' if INTERACTIVE else ''
    END = '\033[0m' if INTERACTIVE else ''


def _short_error(e: Exception) -> str:
    text = str(e)
    if "RESOURCE_EXHAUSTED" in text or "429" in text or "402" in text:
        return "模型額度已用完 (RESOURCE_EXHAUSTED)，請稍後再試或在 .env 更換 AGENT_MODEL / API key。"
    return f"{type(e).__name__}: {text.splitlines()[0][:300] if text else ''}"


async def _ask(runner, text: str) -> str:
    from google.genai import types
    message = types.Content(role="user", parts=[types.Part.from_text(text=text)])
    replies = []
    async for event in runner.run_async(user_id=USER_ID, session_id=SESSION_ID, new_message=message):
        if not (getattr(event, "content", None) and event.content.parts):
            continue
        for part in event.content.parts:
            if part.text:
                replies.append(part.text)
                if INTERACTIVE:
                    print(f"{Color.CYAN}Agent: {part.text}{Color.END}", flush=True)
            elif part.function_call:
                print(f"{Color.YELLOW}[系統訊息] 呼叫工具: {part.function_call.name}{Color.END}", flush=True)
    return "\n".join(replies).strip()


async def main():
    import warnings
    from google.adk.runners import InMemoryRunner
    warnings.filterwarnings("ignore", message=r".*EXPERIMENTAL.*")

    loop = asyncio.get_running_loop()

    # 選擇模型：多個可用且互動模式 → 詢問；只有一個（或非互動）→ 直接用第一個
    chosen = CANDIDATES[0]
    if INTERACTIVE and len(CANDIDATES) > 1:
        print(f"{Color.PURPLE}偵測到多個可用模型，請選擇：{Color.END}")
        for i, (label, _, mid) in enumerate(CANDIDATES, 1):
            print(f"  {Color.GREEN}{i}{Color.END}. {label}  ({mid})")
        while True:
            sel = (await loop.run_in_executor(None, input, "輸入編號 (預設 1): ")).strip()
            if not sel:
                break
            if sel.isdigit() and 1 <= int(sel) <= len(CANDIDATES):
                chosen = CANDIDATES[int(sel) - 1]
                break
            print(f"{Color.RED}  無效，請輸入 1~{len(CANDIDATES)}{Color.END}")
    label, model_obj, model_id = chosen

    agent_obj = build_agent(model_obj)
    runner = InMemoryRunner(agent=agent_obj, app_name=APP_NAME)
    await runner.session_service.create_session(app_name=APP_NAME, user_id=USER_ID, session_id=SESSION_ID)

    if INTERACTIVE:
        print(f"\n{Color.PURPLE}=== ChatSDN Agent ==={Color.END}")
        print(f"{Color.CYAN}目前使用模型：{label}  ({model_id}){Color.END}")
        print(f"輸入 'q', 'exit' 或 'quit' 結束\n")
    try:
        while True:
            prompt = f"{Color.GREEN}使用者提問: {Color.END}" if INTERACTIVE else ""
            try:
                q_text = await loop.run_in_executor(None, input, prompt)
            except EOFError:
                break
            if q_text.strip().lower() in ("q", "exit", "quit"):
                break
            if not q_text.strip():
                continue

            if INTERACTIVE:
                print(f"{Color.DARKCYAN}Agent 處理中...{Color.END}", flush=True)
            try:
                reply = await _ask(runner, q_text)
            except Exception as e:  # 模型 / 工具錯誤不中斷對話
                reply = f"⚠️ {_short_error(e)}"
                if INTERACTIVE:
                    print(f"{Color.RED}{reply}{Color.END}", flush=True)

            if not INTERACTIVE:
                print("[REPLY_BEGIN]", reply or "（agent 無文字回覆）", "[REPLY_END]", sep="\n", flush=True)
            else:
                if not reply:
                    # 模型在工具呼叫後提早結束、未產生最後文字（輕量模型較常見）→ 明確提示，避免像「直接結束」
                    print(f"{Color.YELLOW}（Agent 本輪未回覆，可能在工具呼叫後提早結束；"
                          f"可再說一次、或改用更穩定的模型）{Color.END}", flush=True)
                print()
    finally:
        for ts in mcp_toolsets:
            try:
                await ts.close()
            except Exception:
                pass
        if INTERACTIVE:
            print(f"{Color.YELLOW}結束。{Color.END}")


if __name__ == "__main__":
    asyncio.run(main())
