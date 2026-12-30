using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Collections.Generic;
using Microsoft.Win32;

sealed partial class Capture {
    internal string Mode="",reportName;
    internal static string MatchReport(string folder){
        string path=Path.Combine(folder,new DirectoryInfo(folder).Name+".xlsx");
        if(File.Exists(path))return path;
        string legacy=Path.Combine(folder,"Report.xlsx");if(File.Exists(legacy))return legacy;
        var list=Directory.GetFiles(folder,"HiveDesk_*.xlsx");return list.Length==1?list[0]:path;
    }
    internal static string CasePath(string output,string mode,DateTime now){
        for(int i=0;i<60;i++){
            string path=Path.Combine(output,"HiveDesk_"+mode+"_"+now.AddSeconds(i).ToString("yyyyMMdd_HHmmss",System.Globalization.CultureInfo.InvariantCulture));
            if(!Directory.Exists(path)&&!File.Exists(path))return path;
        }
        throw new IOException("No unused timestamped directory available");
    }
    public string CaseId="";
    public volatile string Phase="Preparing";
    public static string ValidId(string id){
        id=(id??"").Trim();
        return id.Length==0||id.Equals("CASE-",StringComparison.OrdinalIgnoreCase)||id.Equals("CASE",StringComparison.OrdinalIgnoreCase)?"CASE-"+Environment.MachineName+"-"+DateTime.Now.ToString("yyyyMMdd-HHmmss"):id;
    }
    public bool CopyEvidence;
    public readonly List<string[]> Problems=new List<string[]>();
    readonly Dictionary<string,StreamWriter> writers=new Dictionary<string,StreamWriter>();
    readonly SortedDictionary<string,long> counts=new SortedDictionary<string,long>();
    readonly List<string[]> summaries=new List<string[]>();
    readonly List<string[]> findings=new List<string[]>();
    string directory,active="",sid;
    bool serviceMode;
    string lastRef="";
    static readonly UTF8Encoding utf=new UTF8Encoding(false);
    static string Json(string s){
        if(s==null)return "null";
        var b=new StringBuilder(s.Length+2);b.Append('"');
        foreach(char c in s){
            if(c=='\\'||c=='"')b.Append('\\').Append(c);
            else if(c<32||char.IsSurrogate(c))b.Append("\\u").Append(((int)c).ToString("x4"));
            else b.Append(c);
        }
        return b.Append('"').ToString();
    }
    string Write(string dataset,string[] columns,params string[] row){
        Check();
        StreamWriter writer;
        if(!writers.TryGetValue(dataset,out writer)){
            writer=new StreamWriter(Path.Combine(directory,dataset+".jsonl"),false,utf,65536);
            writers.Add(dataset,writer);counts[dataset]=0;
        }
        var b=new StringBuilder("{");
        for(int i=0;i<columns.Length;i++){
            if(i!=0)b.Append(',');
            b.Append(Json(columns[i])).Append(':').Append(Json(row[i]));
        }
        writer.WriteLine(b.Append('}').ToString());
        long line=++counts[dataset];
        return dataset+".jsonl#"+line;
    }
    internal static string Hash(string file){
        using(var sha=SHA256.Create())
        using(var stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))
            return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");
    }
    void Metadata(){
        using(var id=WindowsIdentity.GetCurrent()){
            sid=id.User.Value;
            summaries.Add(new[]{"Examiner",id.Name});
            summaries.Add(new[]{"HKCU mapping",@"HKU\"+sid});
            summaries.Add(new[]{"Administrator",new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator).ToString()});
        }
        summaries.Add(new[]{"Windows directory",winRoot});
        Probe("Domain role",delegate{
            domainController=Convert.ToString(Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\ProductOptions","ProductType",""))=="LanmanNT";
            summaries.Add(new[]{"Domain controller",domainController.ToString()});
        });
        Probe("Windows build",delegate{
            using(var k=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                summaries.Add(new[]{"Windows build",k.GetValue("CurrentBuildNumber")+"."+k.GetValue("UBR")});
        });
        Probe("Select Current",delegate{
            using(var k=Registry.LocalMachine.OpenSubKey(@"SYSTEM\Select")){
                int n=(int)k.GetValue("Current");
                string cs="ControlSet"+n.ToString("000");
                using(var actual=Registry.LocalMachine.OpenSubKey(@"SYSTEM\"+cs)){
                    if(actual==null)throw new IOException("Active control set missing");
                    active=cs;
                }
            }
        });
        summaries.Add(new[]{"Active control set",active==""?"Unknown, keeping aliases":active});
        summaries.Add(new[]{"Time zone",TimeZoneInfo.Local.Id+" "+DateTimeOffset.Now.ToString("zzz")});
        var app=System.Reflection.Assembly.GetExecutingAssembly();
        summaries.Add(new[]{"Version",app.GetName().Version.ToString()});
        summaries.Add(new[]{"Tool SHA-256",Hash(app.Location)});
    }
    void Route(string[] row){
        if(serviceMode && primary){
            lastRef=Write("Services",Svc,row);return;
        }
        string path=row[0];
        if(separateUser && (path.Equals(@"HKU\"+sid,StringComparison.OrdinalIgnoreCase)||path.StartsWith(@"HKU\"+sid+"\\",StringComparison.OrdinalIgnoreCase))){
            path=row[0]="HKCU"+path.Substring(sid.Length+4);
        }
        if(row[2]=="KEY"&&Duplicate(row)){duplicates++;return;}
        string dataset=serviceMode?"Service-registry":path.StartsWith("FILE | ")?"Profiles":path.IndexOf('\\')<0?path:path.Substring(0,path.IndexOf('\\'));
        lastRef=Write(dataset,Reg,row);
        if(row[2]=="ERROR"){Problems.Add(new[]{path,row[7],"ERROR",lastRef});return;}
        if(!serviceMode)Spool(dataset,row);
    }
    public void Save(string target,string[] roots,Action<Capture> test=null,int limit=1000000){
        if(Directory.Exists(target)||File.Exists(target))throw new IOException("Choose a new case folder.");
        directory=target+"."+Guid.NewGuid().ToString("N")+".partial";
        Directory.CreateDirectory(directory);
        var start=DateTime.UtcNow;
        reportName=new DirectoryInfo(target).Name+".xlsx";
        if(Mode=="")Mode=roots==null?"Services":"Registry";
        serviceMode=Mode=="Services";
        try{
            try{
                Check();CaseId=ValidId(CaseId);Metadata();Networks();Phase=serviceMode?"Collecting services":"Reading registry";
                separateUser=Mode=="Registry"&&roots.Contains("HKCU");
                mergedClasses=Mode=="Registry"&&roots.Contains("HKCR")&&(roots.Length>1||IncludeFiles);
                bothUsers=Mode=="Registry"&&(roots.Contains("HKU")||IncludeFiles);
                configAlias=Mode=="Registry"&&roots.Contains("HKCC")&&roots.Contains("HKLM");
                if(test!=null)test(this);
                else if(Mode=="Startup")Probe("Startup",CollectStartup);
                else if(Mode=="ScheduledTasks")Probe("Scheduled tasks",CollectSchedules);
                else if(Mode=="InstalledApps")Probe("Applications",CollectPrograms);
                else if(serviceMode)Probe("Services",Services);
                else {
                    if(CopyEvidence)Note(Path.Combine(Environment.SystemDirectory,"config","SYSTEM"),"SKIP","Raw SYSTEM collection is disabled. Readable live keys are covered by HKLM when selected.");
                    if(IncludeFiles)Probe("Profile and Config discovery",Discover);
                    foreach(string r in roots.Where(x=>x!="HKCR"&&x!="HKCC")){
                        if(r=="HKCU"){
                            if(!roots.Contains("HKU"))Walk(new IntPtr(int.MinValue+3),sid,@"HKU\"+sid,0);
                        }else Walk(new IntPtr(int.MinValue+(r=="HKCC"?5:Array.IndexOf(Roots,r))),"",r,0);
                    }
                    if(IncludeFiles)Probe("Profile and Config collection",()=>CollectFiles(roots));
                    if(roots.Contains("HKCC"))Walk(new IntPtr(int.MinValue+5),"","HKCC",0);
                    if(roots.Contains("HKCR"))Walk(new IntPtr(int.MinValue),"","HKCR",0);
                }
                aliasHashes.Clear();
                Phase="Writing report";Report(roots,start,limit);
            }finally{foreach(var w in spools.Values)w.Dispose();digest.Dispose();foreach(var w in writers.Values)w.Dispose();}
            Phase="Hashing case files";Current="";
            using(var w=new StreamWriter(Path.Combine(directory,"SHA256SUMS.txt"),false,utf)){
                foreach(string p in Directory.GetFiles(directory).OrderBy(x=>x)){
                    Check();if(Path.GetFileName(p)!="SHA256SUMS.txt")w.WriteLine(Hash(p)+"  "+Path.GetFileName(p));
                }
            }
            Check();Directory.Move(directory,target);
        }catch{
            if(Directory.Exists(directory)){
                foreach(var p in Directory.GetFiles(directory))File.Delete(p);
                Directory.Delete(directory);
            }
            throw;
        }
    }
}
