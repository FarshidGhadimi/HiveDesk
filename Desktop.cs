using System;
using System.IO;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Threading;
using System.Collections.Generic;
using System.Reflection;
using System.Security.Principal;
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyProduct("HiveDesk")]
[assembly: AssemblyCompany("Farshid Ghadimi")]
[assembly: AssemblyTitle("HiveDesk")]
[assembly: AssemblyInformationalVersion("1.0.0")]
[assembly: AssemblyDescription("Local Windows evidence review")]

sealed class Desktop : Form {
    static readonly Color Ink=Color.FromArgb(21,43,65),Teal=Color.FromArgb(0,108,104),Paper=Color.FromArgb(241,246,248),Muted=Color.FromArgb(74,94,110);
    readonly Panel top=new Panel(),side=new Panel(),body=new Panel(),main=new Panel(),bar=new Panel(),options=new Panel();
    readonly CheckBox[] roots=new CheckBox[5];
    readonly CheckBox files=new CheckBox(),copyFiles=new CheckBox(),snapshot=new CheckBox();
    readonly RadioButton registry=new RadioButton(),services=new RadioButton(),schedules=new RadioButton(),apps=new RadioButton(),startup=new RadioButton();
    readonly Panel modesBar=new Panel();
    Button showErrors,allFour;
    string progressPrefix="";
    readonly TextBox caseId=new TextBox(),output=new TextBox(),search=new TextBox(),detail=new TextBox();
    readonly DataGridView grid=new DataGridView();
    readonly ComboBox filter=new ComboBox();
    readonly Button[] tabs=new Button[4];
    readonly Label count=new Label(),status=new Label(),host=new Label(),phase=new Label();
    readonly Stopwatch clock=new Stopwatch();
    readonly System.Windows.Forms.Timer tick=new System.Windows.Forms.Timer{Interval=300};
    readonly System.Windows.Forms.Timer debounce=new System.Windows.Forms.Timer{Interval=350};
    readonly ToolTip tips=new ToolTip();
    Button run,stop,open,folder,browse,load,previous,next,copy;
    string activeFolder;
    int tab,page,generation;
    bool busy,changing;
    CancellationTokenSource pending;
    Capture job;
    public readonly float ScaleFactor;
    readonly Label searchLabel=new Label();
    int D(int n){return (int)Math.Round(n*ScaleFactor);}
    void Box(Control c,int x,int y,int w,int h){c.SetBounds(D(x),D(y),D(Math.Max(1,w)),D(Math.Max(1,h)));}
    T Put<T>(Control parent,T c,int x,int y,int w,int h,string text="") where T:Control{
        c.Text=text;Box(c,x,y,w,h);parent.Controls.Add(c);return c;
    }
    Label Heading(Control p,string text,int x,int y,int width,int h,float size,Color color){
        var c=Put(p,new Label{TextAlign=ContentAlignment.MiddleLeft,AutoEllipsis=true,ForeColor=color},x,y,width,h,text);
        c.Font=new Font("Segoe UI",size*ScaleFactor,FontStyle.Bold,GraphicsUnit.Pixel);return c;
    }
    Button Btn(Control p,string text,int x,int y,int width,int h,Color bg,EventHandler click){
        var b=Put(p,new Button{BackColor=bg,ForeColor=Color.White,FlatStyle=FlatStyle.Flat,Cursor=Cursors.Hand},x,y,width,h,text);
        b.FlatAppearance.BorderSize=0;b.Click+=click;
        b.EnabledChanged+=delegate{b.BackColor=b.Enabled?bg:Color.FromArgb(216,226,231);};return b;
    }
    public Desktop(float testScale=0){
        using(var g=CreateGraphics())ScaleFactor=testScale>0?testScale:g.DpiX/96f;
        AutoScaleMode=AutoScaleMode.None;Font=new Font("Segoe UI",13*ScaleFactor,FontStyle.Regular,GraphicsUnit.Pixel);
        Text="HiveDesk 1.0.0   |   Evidence review";BackColor=Paper;ForeColor=Ink;
        StartPosition=FormStartPosition.CenterScreen;Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        var screen=Screen.PrimaryScreen.WorkingArea;
        MinimumSize=new Size(Math.Min(screen.Width,D(900)),Math.Min(screen.Height,D(535)));
        ClientSize=new Size(Math.Min(screen.Width-D(20),D(1220)),Math.Min(screen.Height-D(50),D(790)));
        top.BackColor=Ink;side.BackColor=Color.White;side.AutoScroll=true;
        Controls.AddRange(new Control[]{top,modesBar,side,main});
        Heading(top,"HiveDesk",22,4,150,52,27,Color.White);
        Heading(top,"1.0.0   /   EVIDENCE REVIEW",178,9,270,45,13,Color.Turquoise);
        top.Controls.Add(host);host.TextAlign=ContentAlignment.MiddleRight;host.ForeColor=Color.White;
        host.Text=Environment.MachineName+"    •    "+(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)?"Administrator":"Standard user");
        Put(side,body,0,0,253,719);
        modesBar.BackColor=Color.White;
        string[] labelsTop={"Registry","Services","Scheduled tasks","Installed applications","Startup"};
        int modeIndex=0;
        foreach(var c in new[]{registry,services,schedules,apps,startup}){
            Put(modesBar,c,0,0,160,40,labelsTop[modeIndex++]);
            c.Appearance=Appearance.Button;c.FlatStyle=FlatStyle.Flat;c.FlatAppearance.BorderSize=0;
            c.TextAlign=ContentAlignment.MiddleCenter;c.Cursor=Cursors.Hand;
            c.BackColor=Color.White;c.FlatAppearance.CheckedBackColor=Teal;
            c.FlatAppearance.MouseOverBackColor=Paper;
            c.CheckedChanged+=delegate{c.ForeColor=c.Checked?Color.White:Ink;c.FlatAppearance.MouseOverBackColor=c.Checked?Teal:Paper;};
        }
        registry.Checked=true;
        Put(body,options,0,10,250,302);
        Heading(options,"REGISTRY ROOTS",18,0,220,24,12,Teal);
        string[] labels={"Classes Root","Current User","Local Machine","Users","Current Config"};
        for(int i=0;i<5;i++){
            roots[i]=Put(options,new CheckBox(),18,25+26*i,225,25,global::Capture.Roots[i]+"    "+labels[i]);
            roots[i].CheckedChanged+=delegate{Ready();};
        }
        Btn(options,"Core roots",17,162,94,30,Ink,delegate{for(int i=0;i<5;i++)roots[i].Checked=i!=0;files.Checked=true;});
        Btn(options,"All",117,162,52,30,Ink,delegate{foreach(var r in roots)r.Checked=true;files.Checked=true;});
        Btn(options,"Clear",175,162,59,30,Ink,delegate{foreach(var r in roots)r.Checked=false;files.Checked=false;});
        Put(options,files,18,201,230,29,"Profile hives + Config files");
        Put(options,copyFiles,18,231,230,29,"Copy hives and logs");
        Put(options,snapshot,18,261,231,29,"Use temporary VSS snapshot");
        copyFiles.Enabled=snapshot.Enabled=false;
        tips.SetToolTip(snapshot,"Creates a temporary system-volume snapshot for eligible files. Falls back to live reads.");
        files.CheckedChanged+=delegate{copyFiles.Enabled=files.Checked;copyFiles.Checked=files.Checked;Ready();};
        copyFiles.CheckedChanged+=delegate{snapshot.Enabled=copyFiles.Checked;if(!copyFiles.Checked)snapshot.Checked=false;};
        var about=Put(body,new Label{ForeColor=Muted,Visible=false},18,18,212,276,"SERVICES AND DRIVERS\r\n\r\nSCM, WMI and sc.exe\r\nService registry and triggers\r\nAccounts and process owners\r\nImage hashes and signatures\r\nProcess paths and creation times\r\n\r\nRaw sources are preserved in separate JSONL files.");
        string serviceInfo=about.Text;

        foreach(var choice in new[]{registry,services,schedules,apps,startup})choice.CheckedChanged+=delegate{
            options.Visible=registry.Checked;about.Visible=!registry.Checked;
            about.Text=startup.Checked?"STARTUP\r\n\r\nRun and RunOnce registrations, Explorer policies, StartupApproved, user and common Startup folders and Windows startup commands.\r\n\r\nEntries are grouped by registration and account.":schedules.Checked?"SCHEDULED TASKS\r\n\r\nScheduler, CIM, TaskCache, task files and event history.\r\n\r\nStart counts cover retained events only. Readable definitions are saved as XML and JSONL.":apps.Checked?"INSTALLED APPLICATIONS\r\n\r\nMachine and loaded user profiles, 32-bit and 64-bit uninstall entries, MSI and AppX registrations.\r\n\r\nIncludes system components.":serviceInfo;Ready();
        };
        Heading(body,"CASE ID",18,381,215,26,12,Teal);
        Put(body,caseId,18,409,215,29,global::Capture.ValidId(""));caseId.MaxLength=110;
        Heading(body,"OUTPUT FOLDER",18,443,214,24,12,Teal);
        Put(body,output,18,469,176,27);output.ReadOnly=true;
        browse=Btn(body,"…",198,468,36,27,Ink,delegate{string root=Pick("Choose a private parent folder");if(root!=null){output.Text=root;tips.SetToolTip(output,root);Ready();}});
        browse.AccessibleName="Browse for output folder";
        run=Btn(body,"Create case",18,510,216,39,Teal,Export);
        load=Btn(body,"Open existing case",18,557,168,39,Ink,delegate{
            string folderName=Pick("Open a HiveDesk folder containing JSONL files");
            if(folderName==null)return;
            try{
                if(Directory.GetFiles(folderName,"*.jsonl").Length==0)throw new IOException("No JSONL files found.");
                LoadCase(folderName,null);
            }catch(Exception e){MessageBox.Show(this,e.Message,"Open case");}
        });
        var git=Btn(body,"",190,554,46,46,Color.White,delegate{Launch("https://github.com/FarshidGhadimi");});
        using(var src=Assembly.GetExecutingAssembly().GetManifestResourceStream("mark.png"))
        using(var im=Image.FromStream(src))git.Image=new Bitmap(im,D(31),D(31));
        git.AccessibleName="Farshid Ghadimi on GitHub";tips.SetToolTip(git,"Farshid Ghadimi on GitHub");
        foreach(Control item in body.Controls)if(item.Top>=D(380))item.Top-=D(65);
        allFour=Btn(body,"Create all five",18,537,216,36,Ink,Export);
        tips.SetToolTip(allFour,"Uses your registry selection. Select Registry and at least one root first.");
        body.Height=D(590);
        string[] sections={"","Raw data","Errors","Summary"};
        for(int i=0;i<4;i++){int k=i;tabs[i]=Btn(main,sections[i],0,0,100,36,Ink,delegate{SelectTab(k);});}
        tabs[0].Visible=false;main.Controls.AddRange(new Control[]{searchLabel,search,filter,count,grid,detail,status,bar,phase});
        searchLabel.TextAlign=ContentAlignment.MiddleLeft;searchLabel.ForeColor=Teal;
        search.AccessibleName="Search all records in selected view";filter.DropDownStyle=ComboBoxStyle.DropDownList;
        count.TextAlign=ContentAlignment.MiddleLeft;count.ForeColor=Muted;count.AutoEllipsis=true;
        search.TextChanged+=delegate{if(!changing){page=0;debounce.Stop();debounce.Start();}};
        search.KeyDown+=delegate(object sender,KeyEventArgs e){if(e.KeyCode==Keys.Enter){e.SuppressKeyPress=true;debounce.Stop();RefreshRows();}};
        filter.SelectedIndexChanged+=delegate{if(!changing){page=0;RefreshRows();}};
        debounce.Tick+=delegate{debounce.Stop();RefreshRows();};
        previous=Btn(main,"‹",0,0,30,28,Ink,delegate{if(page>0){page--;RefreshRows();}});
        next=Btn(main,"›",0,0,30,28,Ink,delegate{page++;RefreshRows();});
        previous.AccessibleName="Previous page";next.AccessibleName="Next page";
        grid.AllowUserToAddRows=grid.AllowUserToDeleteRows=grid.RowHeadersVisible=grid.EnableHeadersVisualStyles=false;
        grid.ReadOnly=true;grid.BackgroundColor=Color.White;grid.BorderStyle=BorderStyle.None;
        grid.ColumnHeadersDefaultCellStyle.BackColor=Ink;grid.ColumnHeadersDefaultCellStyle.ForeColor=Color.White;
        grid.ColumnHeadersHeight=D(34);grid.RowTemplate.Height=D(29);grid.GridColor=Paper;
        grid.AlternatingRowsDefaultCellStyle.BackColor=Paper;
        grid.DefaultCellStyle.SelectionBackColor=Teal;grid.DefaultCellStyle.SelectionForeColor=Color.White;
        grid.SelectionMode=DataGridViewSelectionMode.FullRowSelect;grid.MultiSelect=false;
        grid.CurrentCellChanged+=delegate{var r=grid.CurrentRow;detail.Text=r==null?"":Convert.ToString(r.Tag);};
        detail.Multiline=true;detail.ReadOnly=true;detail.ScrollBars=ScrollBars.Vertical;detail.BackColor=Color.White;detail.BorderStyle=BorderStyle.FixedSingle;
        copy=Btn(main,"Copy",0,0,74,32,Ink,delegate{try{if(detail.Text!="")Clipboard.SetText(detail.Text);}catch(Exception e){MessageBox.Show(this,e.Message);}});
        phase.AutoEllipsis=status.AutoEllipsis=true;
        status.TextAlign=phase.TextAlign=ContentAlignment.MiddleLeft;
        status.Text="Choose a source and an output folder, or open an existing case.";
        phase.ForeColor=Muted;phase.Text="Search applies to the selected tab. Use Raw data for all evidence.";
        bar.BackColor=Color.LightSlateGray;
        stop=Btn(main,"Cancel",0,0,98,33,Color.Firebrick,delegate{job.Cancel=true;stop.Enabled=false;phase.Text="Cancelling…";});
        open=Btn(main,"Open Excel",0,0,117,33,Teal,delegate{Launch(global::Capture.MatchReport(activeFolder));});
        folder=Btn(main,"Open folder",0,0,117,33,Ink,delegate{Launch(activeFolder);});
        showErrors=Btn(main,"Show errors",0,0,131,33,Color.FromArgb(153,81,27),delegate{SelectTab(2);});
        showErrors.Enabled=stop.Enabled=open.Enabled=folder.Enabled=false;
        tick.Tick+=delegate{
            status.Text=progressPrefix+job.Phase+"    •    "+job.Rows.ToString("N0")+" rows    •    "+job.Errors+" errors    •    "+clock.Elapsed.ToString(@"hh\:mm\:ss");
            phase.Text=job.Current;
        };
        FormClosing+=delegate(object sender,FormClosingEventArgs e){if(busy){e.Cancel=true;job.Cancel=true;}else CancelSearch();};
        Resize+=delegate{Arrange();};Arrange();Ready();SelectTab(3);
    }
    void Arrange(){
        int width=(int)(ClientSize.Width/ScaleFactor),height=(int)(ClientSize.Height/ScaleFactor);
        Box(top,0,0,width,62);Box(host,width-420,5,392,50);
        Box(modesBar,0,62,width,46);
        for(int i=0;i<5;i++)Box(modesBar.Controls[i],i*width/5,2,width/5-1,42);
        Box(side,0,108,273,height-108);Box(main,289,123,width-306,height-136);
        int w=width-306,h=height-136;
        for(int i=0;i<4;i++)Box(tabs[i],(i-1)*111,0,106,35);
        Box(searchLabel,0,45,104,28);Box(search,107,47,w-329,30);Box(filter,w-212,46,212,30);
        Box(count,0,77,w-90,31);Box(previous,w-76,77,34,27);Box(next,w-36,77,34,27);
        int lower=h<565?72:113;
        Box(grid,0,111,w,h-111-lower-118);
        Box(detail,0,h-lower-110,w-83,lower);Box(copy,w-77,h-lower-110,77,32);
        Box(status,0,h-108,w,29);Box(phase,0,h-80,w,28);Box(bar,0,h-49,w,5);
        Box(stop,0,h-35,98,33);Box(open,108,h-35,117,33);Box(folder,235,h-35,117,33);Box(showErrors,362,h-35,144,33);
    }
    void Ready(){if(allFour!=null)allFour.Enabled=!busy&&output.Text!=""&&registry.Checked&&(files.Checked||roots.Any(c=>c.Checked));if(run!=null)run.Enabled=!busy&&output.Text!=""&&(!registry.Checked||files.Checked||roots.Any(c=>c.Checked));}
    string Pick(string title){
        using(var dialog=new FolderBrowserDialog{Description=title,SelectedPath=output.Text})
            return dialog.ShowDialog(this)==DialogResult.OK?dialog.SelectedPath:null;
    }
    void Launch(string path){
        try{Process.Start(new ProcessStartInfo(path){UseShellExecute=true});}
        catch(Exception ex){MessageBox.Show(this,ex.Message,"HiveDesk");}
    }
    void CancelSearch(){generation++;if(pending!=null){pending.Cancel();pending.Dispose();pending=null;}}
    void SelectTab(int index){
        changing=true;debounce.Stop();tab=index;page=0;search.Clear();filter.Items.Clear();
        for(int i=0;i<4;i++)tabs[i].BackColor=i==tab?Teal:Ink;
        searchLabel.Text=new[]{"","Search all rows","Coverage filter","Summary filter"}[tab];
        if(tab==1){
            filter.Items.Add("All files");
            if(activeFolder!=null)foreach(var f in Directory.GetFiles(activeFolder,"*.jsonl").OrderBy(x=>x))filter.Items.Add(Path.GetFileName(f));
        }
        if(tab==2)filter.Items.AddRange(new[]{"All statuses","ERROR","PARTIAL","SKIP"});
        if(tab==3){
            filter.Items.Add("Case summary");
            if(activeFolder!=null)foreach(string item in new[]{"Service-summary","ScheduledTasks","Task-history","InstalledApps","Startup"})
                if(File.Exists(Path.Combine(activeFolder,item+".jsonl")))filter.Items.Add(item);
        }
        filter.SelectedIndex=0;changing=false;RefreshRows();
    }
    void Populate(Results r){
        grid.SuspendLayout();
        try{
            grid.Rows.Clear();grid.Columns.Clear();
            foreach(string k in r.Fields){
                var col=grid.Columns[grid.Columns.Add(k,k)];
                col.Width=D(k=="Key"?222:k=="Reason"||k=="Data"||k=="Value"||k=="Source"?335:k=="Status"?87:k=="Source / path"?335:185);
                col.SortMode=DataGridViewColumnSortMode.NotSortable;
                if(k=="Key"){col.DisplayIndex=0;col.Frozen=true;}
                if(k=="Bytes"||k=="Part")col.Visible=false;
            }
            for(int i=0;i<r.Rows.Count;i++){
                var row=grid.Rows[grid.Rows.Add(r.Rows[i])];row.Tag=r.Details[i];
            }
            if(grid.Rows.Count>0)detail.Text=r.Details[0];else detail.Text=tab==2&&activeFolder!=null?"No matching errors or skips. Check the status filter and scope.":"";
        }finally{grid.ResumeLayout();}
        previous.Enabled=page>0;next.Enabled=(page+1)*Results.Size<r.Hits;
        count.Text=activeFolder==null?"No case open   •   Start a collection or open a case":String.Format("{0:N0} matches    •    {1:N0} scanned    •    Page {2} of {3}",r.Hits,r.Examined,page+1,Math.Max(1,(r.Hits+Results.Size-1)/Results.Size));
    }
    async void RefreshRows(){
        if(changing||busy)return;
        CancelSearch();int id=generation;
        pending=new CancellationTokenSource();var token=pending.Token;
        int view=tab,pg=page;string query=search.Text,choice=filter.Text,root=activeFolder;
        string[] cols=choice=="Startup"?global::Capture.StartupCols:view==2?global::Capture.GapCols:choice=="ScheduledTasks"?global::Capture.ScheduleCols:choice=="Task-history"?global::Capture.HistoryCols:choice=="InstalledApps"?global::Capture.AppCols:choice=="Service-summary"?global::Capture.SummaryCols:new[]{"Field","Value"};
        previous.Enabled=next.Enabled=false;count.Text="Searching the entire selection…";
        try{
            var results=await Task.Run(delegate{
                if(view==1&&root!=null)return Results.Search(root,choice,query,pg,token);
                var r=new Results{Fields=cols};
                if(root==null)return r;
                string file=Path.Combine(root,(view==2?"Errors":cols.Length==2?"Summary":choice)+".jsonl");
                if(!File.Exists(file))return r;
                foreach(string line in File.ReadLines(file)){
                    token.ThrowIfCancellationRequested();r.Examined++;
                    var obj=Results.Parse(line);var data=Results.Values(obj,cols);
                    if(view==2&&data[0]==""&&obj.ContainsKey("Source"))data[0]=obj["Source"];
                    if(view==2&&string.IsNullOrEmpty(data[2])){
                        data[2]=data[3]=="SKIP"?"SKIP":"ERROR";if(data[3]=="SKIP"||data[3]=="ERROR")data[3]="Errors.jsonl#"+r.Examined;
                    }
                    if(view==2&&choice!="All statuses"&&choice!=data[2])continue;
                    if(!data.Any(v=>v!=null&&v.IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0))continue;
                    if(r.Hits++<pg*Results.Size||r.Rows.Count>=Results.Size)continue;
                    r.Rows.Add(data);r.Details.Add(Results.Describe(cols,data));
                }
                return r;
            },token);
            if(id==generation){Populate(results);if(view==3&&root!=null&&!File.Exists(Path.Combine(root,cols.Length==2?"Summary.jsonl":choice+".jsonl")))count.Text="No saved summary for this view. See the Excel report."; }
        }catch(OperationCanceledException){}
        catch(Exception e){if(id==generation){count.Text="Search failed";detail.Text=e.Message;}}
    }
    internal void LoadCase(string path,Capture captured){
        showErrors.Enabled=true;activeFolder=path;folder.Enabled=true;open.Enabled=File.Exists(global::Capture.MatchReport(path));
        string errors=Path.Combine(path,"Errors.jsonl");
        int gaps=captured!=null?captured.Problems.Count:File.Exists(errors)?File.ReadLines(errors).Count():0;
        bool incomplete=gaps>0||!File.Exists(Path.Combine(path,"SHA256SUMS.txt"));
        bar.BackColor=incomplete?Color.Goldenrod:Teal;
        status.Text=(incomplete?"Completed with gaps":"Completed")+"    •    "+gaps+" coverage records";
        if(captured!=null){
            status.Text+="    •    "+captured.Rows+" source rows    •    "+clock.Elapsed.ToString(@"hh\:mm\:ss");
            phase.Text=incomplete?captured.Denied+" denied reads   /   "+captured.Problems.Count(x=>x[2]=="PARTIAL")+" partial   /   "+captured.Problems.Count(x=>x[1].StartsWith("Copy:"))+" failed copies   /   "+captured.Problems.Count(x=>x[2]=="SKIP")+" skipped   •   See Errors":path;
        }else phase.Text="Opened saved records   •   "+path;
        showErrors.Text="Show errors ("+gaps+")";
        tips.SetToolTip(phase,phase.Text);
        SelectTab(3);
    }
    async void Export(object sender,EventArgs e){
        caseId.Text=global::Capture.ValidId(caseId.Text);
        string[] selected=services.Checked?null:roots.Where(c=>c.Checked).Select(c=>c.Text.Split(' ')[0]).ToArray();
        string mode=registry.Checked?"Registry":services.Checked?"Services":schedules.Checked?"ScheduledTasks":startup.Checked?"Startup":"InstalledApps";
        string[] modes=sender==allFour?new[]{"InstalledApps","Startup","ScheduledTasks","Services","Registry"}:new[]{mode};
        var results=new List<string>();
        var paths=new List<string>();var captures=new List<Capture>();
        CancelSearch();busy=true;sidebarEnabled(false);activeFolder=null;grid.Rows.Clear();detail.Clear();count.Text="Collecting…";
        bar.BackColor=Color.SteelBlue;clock.Restart();
        try{
            for(int i=0;i<modes.Length;i++){
                string scope=modes[i];
                bool isRegistry=scope=="Registry";
                job=new Capture{Mode=scope,CaseId=caseId.Text,IncludeFiles=isRegistry&&files.Checked,CopyEvidence=isRegistry&&copyFiles.Checked,UseSnapshot=isRegistry&&snapshot.Checked};
                progressPrefix=modes.Length==1?"":(i+1)+"/5   "+scope+"   ";
                tick.Start();
                try{
                    string target=global::Capture.CasePath(output.Text,scope,DateTime.Now);
                    string[] selection=scope=="Services"?null:isRegistry?selected:new string[0];
                    await Task.Run(()=>job.Save(target,selection));
                    paths.Add(target);captures.Add(job);
                    results.Add(Path.GetFileName(target)+"   /   "+job.Problems.Count+" coverage records");
                }catch(OperationCanceledException){results.Add(scope+" cancelled. Previous completed reports were kept.");break;}
                catch(Exception ex){results.Add(scope+" failed: "+ex.Message);}
            }
        }finally{tick.Stop();clock.Stop();busy=false;sidebarEnabled(true);Ready();}
        if(paths.Count>0)LoadCase(paths.Last(),captures.Last());
        else {SelectTab(3);status.Text="No finished report";phase.Text=results.Last();bar.BackColor=Color.DarkOrange;}
        if(modes.Length>1||paths.Count==0)MessageBox.Show(this,string.Join(Environment.NewLine,results),"Collection results");
    }
    void sidebarEnabled(bool enabled){
        modesBar.Enabled=side.Enabled=search.Enabled=filter.Enabled=enabled;stop.Enabled=!enabled;
        showErrors.Enabled=open.Enabled=folder.Enabled=false;foreach(var b in tabs)b.Enabled=enabled;
    }
    [STAThread] static void Main(){
        Thread.CurrentThread.CurrentUICulture=new System.Globalization.CultureInfo("en-US");
        Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);Application.Run(new Desktop());
    }
}
