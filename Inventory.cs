using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Net.NetworkInformation;
using System.Collections.Generic;
using Microsoft.Win32;

sealed partial class Capture {
    readonly Dictionary<string,BinaryWriter> spools=new Dictionary<string,BinaryWriter>();
    readonly Dictionary<string,long> totals=new Dictionary<string,long>();
    readonly Dictionary<string,string[]> serviceExtras=new Dictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string,string[]> processes=new Dictionary<string,string[]>();
    readonly HashSet<string> aliasHashes=new HashSet<string>(StringComparer.Ordinal);
    readonly System.Security.Cryptography.SHA256 digest=System.Security.Cryptography.SHA256.Create();
    long duplicates;
    bool separateUser,mergedClasses,configAlias,bothUsers;
    string SpoolPath(string root){return Path.Combine(directory,root+".rows");}
    bool Duplicate(string[] r){
        string path=r[0],alias=null;
        if(mergedClasses||bothUsers){
            foreach(var prefix in new[]{@"HKLM\SOFTWARE\Classes",@"HKU\"+sid+@"\Software\Classes",@"HKU\"+sid+"_Classes",@"HKCU\Software\Classes","HKCR"}){
                if(path.Equals(prefix,StringComparison.OrdinalIgnoreCase)||path.StartsWith(prefix+"\\",StringComparison.OrdinalIgnoreCase)){
                    alias="Classes"+path.Substring(prefix.Length);break;
                }
            }
        }
        if(configAlias){
            string prefix=@"HKLM\SYSTEM\"+active+@"\Hardware Profiles\Current";
            if(path.StartsWith(prefix+"\\",StringComparison.OrdinalIgnoreCase)||path.Equals(prefix,StringComparison.OrdinalIgnoreCase))alias="HKCC"+path.Substring(prefix.Length);
            if(path.StartsWith("HKCC\\",StringComparison.OrdinalIgnoreCase)||path=="HKCC")alias=path;
        }
        if(alias==null)return false;
        string token=alias.ToUpperInvariant()+"\0"+r[1].ToUpperInvariant()+"\0"+r[2]+"\0"+r[4]+"\0"+r[5]+"\0"+r[3];
        string hash=Convert.ToBase64String(digest.ComputeHash(utf.GetBytes(token)));
        if(path.StartsWith("HKCR",StringComparison.OrdinalIgnoreCase))return aliasHashes.Contains(hash);
        if(alias.StartsWith("Classes",StringComparison.Ordinal)){
            if(!mergedClasses&&path.StartsWith("HKLM",StringComparison.OrdinalIgnoreCase))return false;
            aliasHashes.Add(hash);
            hash=(path.StartsWith("HKLM",StringComparison.OrdinalIgnoreCase)?"M":"U")+hash;
        }
        return !aliasHashes.Add(hash);
    }
    void Spool(string root,string[] r){
        BinaryWriter bw;
        if(!spools.TryGetValue(root,out bw)){
            bw=new BinaryWriter(new FileStream(SpoolPath(root),FileMode.CreateNew,FileAccess.Write,FileShare.None,131072),utf);
            spools.Add(root,bw);totals[root]=0;
        }
        foreach(string value in r)bw.Write(value??"");
        bw.Write(lastRef);totals[root]++;
    }
    void Networks(){
        summaries.Add(new[]{"OS architecture",Environment.Is64BitOperatingSystem?"64-bit":"32-bit"});
        summaries.Add(new[]{"User SID",sid});
        Probe("Windows version",delegate{
            using(var k=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                summaries.Add(new[]{"Windows edition",Value(k,"EditionID")+" / "+Value(k,"DisplayVersion")+" / "+Value(k,"InstallationType")});
        });
        Probe("Local interfaces",delegate{
            foreach(var nic in NetworkInterface.GetAllNetworkInterfaces().Where(x=>x.NetworkInterfaceType!=NetworkInterfaceType.Loopback)){
                Probe(nic.Name,delegate{
                    var ip=nic.GetIPProperties();
                    summaries.Add(new[]{"Adapter",nic.Name+" / "+nic.OperationalStatus+" / "+nic.Description});
                    summaries.Add(new[]{"IP addresses",string.Join(", ",ip.UnicastAddresses.Select(a=>a.Address.ToString()).DefaultIfEmpty("None"))});
                    summaries.Add(new[]{"Gateway",string.Join(", ",ip.GatewayAddresses.Select(a=>a.Address.ToString()).DefaultIfEmpty("None"))});
                    summaries.Add(new[]{"DNS servers",string.Join(", ",ip.DnsAddresses.Select(a=>a.ToString()).DefaultIfEmpty("None"))});
                });
            }
        });
    }
    void Report(string[] roots,DateTime start,int limit){
        foreach(var w in spools.Values)w.Dispose();
        foreach(var n in notes)Write("Sources",new[]{"Source","Result","Details"},n);
        foreach(var p in Problems)Write("Errors",GapCols,p);
        foreach(var s in serviceSummary)Write("Service-summary",SummaryCols,s);
        if(Mode=="Registry"){
            foreach(var root in roots)if(!totals.ContainsKey(root))totals[root]=0;
            if(IncludeFiles)summaries.Add(new[]{"Hive sources","ProfileList, profile folders, Windows System32 Config and Amcache. See Hive-files.jsonl and Acquisition.jsonl."});
            summaries.Add(new[]{"Registry keys read",Keys.ToString()});summaries.Add(new[]{"Registry values read",Values.ToString()});
            summaries.Add(new[]{"Denied reads",Denied.ToString()});
            summaries.Add(new[]{"Repeated alias rows omitted",duplicates.ToString()});
            summaries.Add(new[]{"Row convention","Empty keys have type KEY. Long values use numbered parts. Errors are listed separately."});
            if(mergedClasses)summaries.Add(new[]{"Classes","Matching HKCR values are shown under their source root. Only additional records appear under HKCR."});
        }else if(serviceMode){
            totals["Services"]=serviceSummary.Count;
            summaries.Add(new[]{"Sources",@"SCM, Win32_Service, Win32_SystemDriver, Win32_Process, sc.exe, HKLM\"+ServiceKey});
            summaries.Add(new[]{"Process times","Process creation UTC is not necessarily the service start time. A host may be shared."});
        }else if(Mode=="ScheduledTasks"){
            totals["Scheduled tasks"]=scheduled.Count;
            summaries.Add(new[]{"Sources",@"Task Scheduler COM, CIM, HKLM\"+taskRoot+", "+Environment.SystemDirectory+@"\Tasks, TaskScheduler/Operational"});
            summaries.Add(new[]{"Task XML","Readable definitions are saved alongside the report. Task-xml.jsonl retains the source text."});
        }else if(Mode=="InstalledApps"){
            totals["Installed apps"]=programs.Count;
            summaries.Add(new[]{"Sources",@"HKLM and loaded HKU Software\Microsoft\Windows\CurrentVersion\Uninstall (native and 32-bit), Windows Installer, AppX deployment and user stores"});
        }else totals["Startup"]=startupRows.Count;
        var sourceCounts=new SortedDictionary<string,int>();
        IEnumerable<string> sources=Mode=="ScheduledTasks"?scheduled.Values.SelectMany(x=>x[1].Split('|')):
            Mode=="Startup"?startupRows.Values.SelectMany(x=>x[6].Split('|')):
            Mode=="InstalledApps"?programs.SelectMany(x=>x[7].Split('|')):Enumerable.Empty<string>();
        foreach(var g in sources.GroupBy(x=>x))sourceCounts.Add(g.Key,g.Count());
        if(serviceMode)for(int j=0;j<4;j++){
            int index=new[]{12,13,16,17}[j];
            sourceCounts[Svc[index]]=services.Values.Count(x=>x[index]=="Yes");
        }
        var header=new List<string[]>{
            new[]{"Collection",Mode},new[]{"Computer name",Environment.MachineName},new[]{"Case ID",CaseId},
            new[]{"Status",Problems.Count==0?"Completed":"Completed with gaps"},
            new[]{"Output rows",totals.Values.Sum().ToString()},new[]{"Errors sheet rows",Problems.Count.ToString()},
            new[]{"Errors",Problems.Count(x=>x[2]=="ERROR").ToString()},new[]{"Partial",Problems.Count(x=>x[2]=="PARTIAL").ToString()},new[]{"Skipped",Problems.Count(x=>x[2]=="SKIP").ToString()},
            new[]{"Started UTC",start.ToString("o")},new[]{"Collection end UTC",DateTime.UtcNow.ToString("o")},
            new[]{"Selected scope",Mode=="Registry"?string.Join(", ",roots)+(IncludeFiles?" + files":""):Mode}
        };
        foreach(var d in totals)header.Add(new[]{"Rows / "+d.Key,d.Value.ToString()});
        header.AddRange(summaries);
        foreach(var n in notes.Where(x=>x[1]=="OK"||x[1]=="INFO"))header.Add(new[]{n[0],n[2]});
        header.Add(new[]{"Reference format","File name # one-based JSONL line. SHA256SUMS.txt lists file hashes."});
        foreach(var d in sourceCounts)header.Add(new[]{"Observed via "+d.Key,d.Value.ToString()});
        foreach(var d in counts)header.Add(new[]{d.Key+".jsonl",d.Value+" source records"});
        using(var stream=File.Create(Path.Combine(directory,reportName)))
        using(var book=new Workbook(stream,limit)){
            book.Start("Summary","Field","Value");
            foreach(var r in header){book.Add(r);Write("Summary",new[]{"Field","Value"},r);}
            if(serviceMode){
                book.Start("Services",SummaryCols.Concat(new[]{"Image command","Description","Service type","Delayed auto start","ServiceDll","Failure command","Triggers","SDDL","Exit code","Error control","WMI","SCM","sc.exe","Registry","Process name","Process path","Process created UTC","Binary path","Created UTC","Modified UTC","Accessed UTC","ServiceDll SHA-256","ServiceDll signature","Required privileges","Dependencies"}).ToArray());
                foreach(var r in serviceSummary){
                    Check();var f=services[r[0]];string[] extra,proc;
                    if(!processes.TryGetValue(f[6]??"",out proc))proc=new string[3];
                    if(!serviceExtras.TryGetValue(r[0],out extra))extra=new string[8];
                    book.Add(r.Concat(new[]{string.IsNullOrEmpty(f[5])?f[20]:f[5],f[8],f[7]??f[18],f[10],f[26],f[27],f[28],f[29],f[9],f[11],f[12],f[13],f[16],f[17]}).Concat(proc).Concat(extra).ToArray());
                }
            }else if(Mode=="ScheduledTasks"){
                var events=history.ToLookup(x=>x[0],StringComparer.OrdinalIgnoreCase);
                var chunks=new Dictionary<string,List<string>>(StringComparer.OrdinalIgnoreCase);
                int max=1;
                foreach(var task in scheduled.Values){
                    var parts=new List<string>();var lines=new StringBuilder();int n=0;
                    foreach(var ev in events[task[0]]){
                        Check();string line=string.Join(" | ",ev.Skip(1)).Replace("\r"," ").Replace("\n"," ");
                        if(lines.Length+line.Length>31000||n>=240){parts.Add(lines.ToString());lines.Clear();n=0;}
                        lines.AppendLine(line);n++;
                    }
                    if(lines.Length>0)parts.Add(lines.ToString());
                    max=Math.Max(max,parts.Count);chunks.Add(task[0],parts);
                }
                max=Math.Min(max,16384-ScheduleCols.Length);
                book.Start("Scheduled tasks",ScheduleCols.Concat(Enumerable.Range(1,max).Select(n=>"History "+n+" / UTC | ID | Operation | Instance | Account | Process | PID | Result | Record | Reference")).ToArray());
                foreach(var task in scheduled.Values){
                    Check();var parts=chunks[task[0]];var data=new string[ScheduleCols.Length+max];
                    task.CopyTo(data,0);parts.CopyTo(0,data,ScheduleCols.Length,Math.Min(max,parts.Count));book.Add(data);
                }
            }else if(Mode=="InstalledApps"){
                book.Start("Installed apps",AppCols);foreach(var p in programs){Check();book.Add(p);}
            }else if(Mode=="Startup"){
                book.Start("Startup",StartupCols);foreach(var p in startupRows.Values){Check();book.Add(p);}
            }else foreach(string root in totals.Keys.OrderBy(x=>x)){
                var fields=Reg.Concat(new[]{"Reference"}).ToArray();book.Start(root,fields);
                if(!spools.ContainsKey(root))continue;
                Current=root;Phase="Writing "+root;
                string path=SpoolPath(root);
                using(var br=new BinaryReader(File.OpenRead(path),utf)){
                    var row=new string[fields.Length];
                    for(long n=0;n<totals[root];n++){
                        Check();for(int i=0;i<row.Length;i++)row[i]=br.ReadString();book.Add(row);
                    }
                }
                File.Delete(path);
            }
            book.Start("Errors",GapCols);
            foreach(var p in Problems){Check();book.Add(p);}
            book.Finish();
        }
    }
}
