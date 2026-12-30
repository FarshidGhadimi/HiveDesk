using System;
using System.IO;
using System.Linq;
using System.Xml;
using System.Xml.Linq;
using System.Diagnostics.Eventing.Reader;
using System.Collections.Generic;
using System.Management;
using System.Runtime.InteropServices;
using Microsoft.Win32;

sealed partial class Capture {
    internal static readonly string[] ScheduleCols={"Task","Sources","State","Enabled","Run as","Run level","Logon type","Actions","Arguments","Working directory","Triggers","Last run UTC","Next run UTC","Last result","Missed runs","Recorded starts","Recorded completions","Recorded failures","Author","Registered","Task ID","Last file write UTC","Runtime limit","Multiple instances","SDDL","Reference","XML file","Engine PID","Running action","Instance ID","Action SHA-256","Action signature","Action signer","Last launch PID","Last observed process","Last recorded event UTC","Required privileges","Allow demand start","Hidden","First history reference"};
    internal static readonly string[] HistoryCols={"Task","Time UTC","Event ID","Operation","Instance","Account","Process","PID","Result","Record ID","Reference"};
    readonly SortedDictionary<string,string[]> scheduled=new SortedDictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    readonly List<string[]> history=new List<string[]>();
    readonly List<string[]> actions=new List<string[]>();
    bool logReadable;
    static readonly string[] ActionCols={"Task","Action type","Command","Arguments","Working directory","SHA-256","Authenticode","Signer","Reference"};
    static string ClockTime(DateTime time){return time.Year<1901?"":time.ToUniversalTime().ToString("o");}
    internal string[] Entry(string path,string source){
        Check();path="\\"+path.TrimStart('\\');Current=path;
        string[] task;
        if(!scheduled.TryGetValue(path,out task)){
            task=Enumerable.Repeat("",ScheduleCols.Length).ToArray();task[0]=path;scheduled.Add(path,task);
        }
        if(!task[1].Split('|').Contains(source))task[1]+=(task[1]==""?"":"|")+source;
        return task;
    }
    static XElement XmlRoot(string xml){
        using(var reader=XmlReader.Create(new StringReader(xml),new XmlReaderSettings{DtdProcessing=DtdProcessing.Prohibit,XmlResolver=null,MaxCharactersInDocument=16000000}))
            return XElement.Load(reader);
    }
    static string Field(XElement node,string name){
        var e=node.Descendants().FirstOrDefault(n=>n.Name.LocalName==name);return e==null?"":e.Value;
    }
    readonly HashSet<string> definitions=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    internal void Definition(string[] task,string xml,string source){
        string reference=Write("Task-xml",new[]{"Task","Source","XML"},task[0],source,xml);
        var root=XmlRoot(xml);
        if(!definitions.Add(task[0]))return;
        task[25]=reference;
        Probe(task[0]+" / save XML",delegate{
            string name="Task-"+definitions.Count.ToString("D6")+".xml";
            using(var output=XmlWriter.Create(Path.Combine(directory,name),new XmlWriterSettings{Encoding=utf,NewLineHandling=NewLineHandling.Entitize}))root.Save(output);
            task[26]=name;
        });
        task[36]=string.Join(" | ",root.Descendants().Where(x=>x.Name.LocalName=="Privilege").Select(x=>x.Value));
        task[37]=Field(root,"AllowStartOnDemand");task[38]=Field(root,"Hidden");
        task[4]=Field(root,"UserId");if(task[4]=="")task[4]=Field(root,"GroupId");
        task[5]=Field(root,"RunLevel");task[6]=Field(root,"LogonType");task[18]=Field(root,"Author");task[19]=Field(root,"Date");
        var settings=root.Elements().FirstOrDefault(x=>x.Name.LocalName=="Settings");
        if(settings!=null){
            task[22]=Field(settings,"ExecutionTimeLimit");task[23]=Field(settings,"MultipleInstancesPolicy");
            if(task[3]=="")task[3]=Field(settings,"Enabled");
        }
        foreach(var node in root.Elements().Where(x=>x.Name.LocalName=="Triggers").SelectMany(x=>x.Elements())){
            string detail=node.Name.LocalName+" "+string.Join(" | ",node.Descendants().Where(x=>!x.HasElements).Select(x=>x.Name.LocalName+"="+x.Value));
            task[10]+=detail+"\n";
            Write("Task-triggers",new[]{"Task","Type","Details","XML","Reference"},task[0],node.Name.LocalName,detail,node.ToString(),reference);
        }
        foreach(var node in root.Elements().Where(x=>x.Name.LocalName=="Actions").SelectMany(x=>x.Elements())){
            string type=node.Name.LocalName,target=Field(node,"Command"),args=Field(node,"Arguments"),wd=Field(node,"WorkingDirectory");
            if(type=="ComHandler"){target=Field(node,"ClassId");args=Field(node,"Data");}
            task[7]+=type+" "+target+"\n";task[8]+=args+"\n";task[9]+=wd+"\n";
            string[] b=type=="Exec"?Binary("\""+target.Trim('"')+"\"","Scheduled action",reference):new string[12];
            var action=new[]{task[0],type,target,args,wd,b[4],b[5],b[6],reference};
            actions.Add(action);Write("Scheduled-actions",ActionCols,action);
            task[30]+=b[4]+"\n";task[31]+=b[5]+"\n";task[32]+=b[6]+"\n";
        }
    }
    static void Release(object obj){if(obj!=null&&Marshal.IsComObject(obj))Marshal.ReleaseComObject(obj);}
    void FolderTasks(dynamic folderObject,int depth){
        if(depth>128){Note("Scheduler","ERROR","Folder depth limit");return;}
        string folderPath=folderObject.Path;
        Probe("Task Scheduler "+folderPath,delegate{
            dynamic collection=folderObject.GetTasks(1);
            try{
                for(int i=1;i<=collection.Count;i++){
                    Check();int at=i;
                    Probe(folderPath+" task "+at,delegate{
                        dynamic item=collection[at];
                        try{
                            string path=item.Path;
                            var task=Entry(path,"Scheduler");
                            task[2]=State((int)item.State);task[3]=Convert.ToString((object)item.Enabled);
                            Probe(path+" XML",()=>Definition(task,(string)item.Xml,"Scheduler"));
                            Probe(path+" runtime",delegate{
                                task[11]=ClockTime((DateTime)item.LastRunTime);task[12]=ClockTime((DateTime)item.NextRunTime);
                                task[13]=Convert.ToString((object)item.LastTaskResult);task[14]=Convert.ToString((object)item.NumberOfMissedRuns);
                            });
                            Probe(path+" SDDL",()=>task[24]=(string)item.GetSecurityDescriptor(7));
                        }finally{Release((object)item);}
                    });
                }
            }finally{Release((object)collection);}
        });
        Probe("Task folders "+folderPath,delegate{
            dynamic folders=folderObject.GetFolders(0);
            try{
                for(int i=1;i<=folders.Count;i++){
                    int at=i;Probe(folderPath+" child "+at,delegate{
                        dynamic child=folders[at];try{FolderTasks(child,depth+1);}finally{Release((object)child);}
                    });
                }
            }finally{Release((object)folders);}
        });
    }
    static string State(int state){return state>=0&&state<=4?new[]{"Unknown","Disabled","Queued","Ready","Running"}[state]:state.ToString();}
    void Scheduler(){
        dynamic manager=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service",true));
        try{
            manager.Connect();
            dynamic top=manager.GetFolder("\\");
            try{FolderTasks(top,0);}finally{Release((object)top);}
            dynamic running=manager.GetRunningTasks(1);
            try{
                for(int i=1;i<=running.Count;i++){
                    dynamic r=running[i];try{
                        string path=r.Path;var t=Entry(path,"Running");
                        t[27]+=Convert.ToString((object)r.EnginePID)+"\n";t[28]+=(string)r.CurrentAction+"\n";t[29]+=(string)r.InstanceGuid+"\n";
                        Write("Task-running",new[]{"Task","Engine PID","Instance","Current action"},path,Convert.ToString((object)r.EnginePID),(string)r.InstanceGuid,(string)r.CurrentAction);
                    }finally{Release((object)r);}
                }
            }finally{Release((object)running);}
        }finally{Release((object)manager);}
    }
    void CimTasks(){
        using(var q=new ManagementObjectSearcher(@"root\Microsoft\Windows\TaskScheduler","SELECT TaskName,TaskPath,State FROM MSFT_ScheduledTask"))
        using(var items=q.Get())foreach(ManagementObject row in items)using(row){
            var t=Entry(Convert.ToString(row["TaskPath"])+row["TaskName"],"CIM");
            string state=State(Convert.ToInt32(row["State"]));if(t[2]=="")t[2]=state;
            Write("Task-cim",new[]{"Task","State"},t[0],state);
        }
    }
    const string taskRoot=@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache";
    void TaskTree(RegistryKey k,string parent,int depth){
        if(depth>128){Note(parent,"ERROR","TaskCache depth limit");return;}
        foreach(string sub in k.GetSubKeyNames()){
            string path=parent+"\\"+sub;
            Probe("TaskCache Tree "+path,delegate{
                using(var child=k.OpenSubKey(sub)){
                    if(child==null)throw new IOException("Missing subkey");
                    string guid=Convert.ToString(child.GetValue("Id"));
                    if(guid!="")Entry(path,"Tree")[20]=guid;
                    TaskTree(child,path,depth+1);
                }
            });
        }
    }
    void TaskRegistry(){
        using(var k=Registry.LocalMachine.OpenSubKey(taskRoot+@"\Tasks")){
            if(k==null)throw new IOException("TaskCache Tasks missing");
            foreach(string id in k.GetSubKeyNames())Probe("TaskCache "+id,delegate{
                using(var sub=k.OpenSubKey(id)){
                    if(sub==null)throw new IOException("TaskCache key unavailable");
                    string path=Convert.ToString(sub.GetValue("Path"));if(path=="")path="[Unknown]\\"+id;
                    var t=Entry(path,"TaskCache");t[20]=id;
                    if(t[25]=="")t[25]=Write("Task-cache-index",new[]{"Task","ID"},t[0],id);
                }
            });
        }
    }
    void TaskFiles(string root,string folder){
        foreach(var path in Directory.EnumerateFileSystemEntries(folder)){
            Check();Probe(path,delegate{
                var a=File.GetAttributes(path);
                if((a&FileAttributes.ReparsePoint)!=0){Note(path,"SKIP","Linked file or folder");return;}
                if((a&FileAttributes.Directory)!=0){TaskFiles(root,path);return;}
                var task=Entry(path.Substring(root.Length),"Task file");var info=new FileInfo(path);
                task[21]=info.LastWriteTimeUtc.ToString("o");
                if(info.Length>16000000)throw new InvalidDataException("Definition larger than 16 MB");
                Write("Task-files",new[]{"Task","File","SHA256","Last write UTC"},task[0],path,Hash(path),task[21]);
                Definition(task,File.ReadAllText(path),"Task file");
            });
        }
    }
    static string EventField(XElement x,string name){
        var found=x.Descendants().FirstOrDefault(a=>(string)a.Attribute("Name")==name);return found==null?"":found.Value;
    }
    internal void EventRow(int code,string xml,string time,string id){
        XElement x=XmlRoot(xml);
        string name=EventField(x,"TaskName");if(name=="")return;
        var task=Entry(name,"History");
        if(code==100||code==102||code==101||code==103||code==202||code==203){
            int pos=code==100?15:code==102?16:17;
            task[pos]=(task[pos]==""?1:int.Parse(task[pos])+1).ToString();
        }
        string reference=Write("Task-event-xml",new[]{"Record","XML"},id,xml);
        string instance=EventField(x,"InstanceId");if(instance=="")instance=EventField(x,"TaskInstanceId");
        string pid=EventField(x,"ProcessID");if(pid==""&&EventField(x,"EnginePID")!="")pid="Engine "+EventField(x,"EnginePID");
        string proc=EventField(x,"ActionName");if(proc=="")proc=EventField(x,"Path");
        string result=EventField(x,"ResultCode");if(result=="")result=EventField(x,"ErrorCode");
        var op=new Dictionary<int,string>{{100,"Start"},{101,"Start failure"},{102,"Completion"},{103,"Start error"},{107,"Trigger"},{110,"Manual trigger"},{129,"Process launch"},{200,"Action start"},{201,"Action completion"},{202,"Action failure"},{203,"Launch failure"}};
        var r=new[]{task[0],time,code.ToString(),op.ContainsKey(code)?op[code]:"Other",instance,EventField(x,"UserContext"),proc,pid,result,id,reference};
        history.Add(r);string link=Write("Task-history",HistoryCols,r);
        if(task[39]=="")task[39]=link;
        if(code==129){task[33]=pid;task[34]=proc;}
        if(proc!="")task[34]=proc;
        task[35]=time;
    }
    void Events(){
        const string channel="Microsoft-Windows-TaskScheduler/Operational";
        using(var config=new EventLogConfiguration(channel))if(!config.IsEnabled)Note(channel,"PARTIAL","History is disabled. Reading any retained events.");
        using(var reader=new EventLogReader(new EventLogQuery(channel,PathType.LogName,"*[System[(EventID=100 or EventID=101 or EventID=102 or EventID=103 or EventID=107 or EventID=110 or EventID=129 or EventID=200 or EventID=201 or EventID=202 or EventID=203)]]"))){
            for(;;){
                Check();using(var e=reader.ReadEvent()){
                    if(e==null)break;
                    Probe(channel+" / "+e.RecordId,()=>EventRow(e.Id,e.ToXml(),e.TimeCreated.HasValue?ClockTime(e.TimeCreated.Value):"",e.RecordId.ToString()));
                }
            }
        }
        logReadable=history.Any(r=>r[2]=="100");
        if(!logReadable)Note(channel,"PARTIAL","No retained start events. Lifetime execution count unknown.");
    }
    void CollectSchedules(){
        Phase="Task definitions";Probe("Task Scheduler COM",Scheduler);Probe("Task Scheduler CIM",CimTasks);
        Probe("TaskCache",TaskRegistry);
        Probe("TaskCache Tree",delegate{using(var tree=Registry.LocalMachine.OpenSubKey(taskRoot+@"\Tree")){if(tree==null)throw new IOException("Tree unavailable");TaskTree(tree,"",0);}});
        string path=Path.Combine(Environment.SystemDirectory,"Tasks");
        Probe(path,()=>TaskFiles(path,path));
        Phase="Task history";Probe("Microsoft-Windows-TaskScheduler/Operational",Events);
        foreach(var task in scheduled.Values){
            for(int i=15;i<=17;i++)if(task[i]=="")task[i]=logReadable?"0 observed":"Unknown";
            if(task[1]=="History")task[2]="History only";
            if(!definitions.Contains(task[0])&&task[1]!="History")Note(task[0],"PARTIAL","No readable XML definition");
            Write("ScheduledTasks",ScheduleCols,task);Rows++;
        }
        summaries.Add(new[]{"History scope","Retained Operational events. Counts do not cover the lifetime of a task."});
        summaries.Add(new[]{"History rows",history.Count.ToString()});
        summaries.Add(new[]{"Task paths",scheduled.Count.ToString()});
        if(scheduled.Count==0)Note("Task inventory","ERROR","No task paths returned.");
    }
}
