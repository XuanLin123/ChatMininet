from tkinter import PhotoImage
from PIL     import Image



def LoadAwsVisualizer(m2editor , icon_file="Network/Aws/icons" , check=False) : 
    # ResizeImg(f"{icon_file}/aws-ec2.png" , f"{icon_file}/aws-ec2.png" , -7 )
    # ResizeImg(f"{icon_file}/aws-vpc.png" , f"{icon_file}/aws-vpc.png" , -10)

    m2editor.images.update({"EC2" : PhotoImage(file=f"{icon_file}/aws-ec2.png")})
    m2editor.images.update({"VPC" : PhotoImage(file=f"{icon_file}/aws-vpc.png")})

    tools_list = list (m2editor. tools)
    tools_list.extend (["EC2" , "VPC"])
    m2editor.tools  = tuple(tools_list)

    m2editor.toolbar = m2editor.createToolbar()

    m2editor.toolbar.grid   ( column=0    , row=0 , sticky='nsew')
    m2editor.cframe .grid   ( column=1    , row=0       )
    m2editor.columnconfigure( 1           , weight=1    )
    m2editor.rowconfigure   ( 0           , weight=1    )
    m2editor.pack           ( expand=True , fill='both' )

    m2editor.nodePrefixes.update({"EC2" : "ec2-"})
    setattr(m2editor, "clickEC2"    , clickEC2  .__get__(m2editor, m2editor.__class__))
    setattr(m2editor , "AwsNewNode" , AwsNewNode.__get__(m2editor, m2editor.__class__))

    if check : 
        [print(i) for i in m2editor.images]
        [print(t) for t in m2editor.tools ]

# -----------------------------------------------------------------------------

def clickEC2(m2editor , event) : 
    "Add a new EC2 to our canvas."
    m2editor.AwsNewNode('EC2' , event)



def AwsNewNode(m2editor , node , event) : 
    c     = m2editor.canvas
    x , y = c.canvasx( event.x ) , c.canvasy( event.y )
    name  = m2editor.nodePrefixes[ node ]

    if node == "EC2" : 
        m2editor.hostCount += 1
        name = m2editor.nodePrefixes[ node ] + str( m2editor.hostCount )
        m2editor.hostOpts[name] = {'sched':'host'}
        m2editor.hostOpts[name]['nodeNum']=m2editor.hostCount
        m2editor.hostOpts[name]['hostname']=name
        m2editor.hostOpts[name]['nodeType']=node


    icon = m2editor.nodeIcon( node, name )
    item = m2editor.canvas.create_window( 
        x , y , anchor='c' , window=icon , tags=node 
    )
    m2editor.widgetToItem[ icon ] = item
    m2editor.itemToWidget[ item ] = icon
    m2editor.selectItem( item )
    icon.links = {}

# -----------------------------------------------------------------------------

def ResizeImg(input , output , scale) : 
    img = Image.open(input)

    if scale > 0 : 
        new_width   = int(img.width  * scale)
        new_height  = int(img.height * scale)
    elif scale < 0 : 
        new_width   = int(img.width  / (scale*-1))
        new_height  = int(img.height / (scale*-1))
    else : 
        print("Error scale cannot be 0")
        exit(1)

    img_resized = img.resize((new_width, new_height), Image.LANCZOS)

    img_resized.save(output)
    print(f"pictures saved into : {output}")
