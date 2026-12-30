using System;
using System.IO;
using Microsoft.Win32;
using System.Collections.Generic;
using System.Security.Principal;

sealed partial class Capture {
    public bool IncludeFiles;
    readonly Dictionary<string,string> mapped=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
    readonly SortedDictionary<string,string[]> files=new SortedDictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    const string classes=@"AppData\Local\Microsoft\Windows\UsrClass.dat";
    void MapProfile(string home,string sid){
        if(string.IsNullOrEmpty(home))return;
        if(!string.IsNullOrEmpty(sid)){
            mapped[Path.Combine(home,"NTUSER.DAT")]=@"HKU\"+sid;
            mapped[Path.Combine(home,classes)]=@"HKU\"+sid+"_Classes";
        }
    }
    void Inventory(string file,bool config){
        Check();
        if(files.ContainsKey(file))return;
        var row=new[]{file,config?"Config":"Profile","","","","","",""};
        files.Add(file,row);
        Probe(file,delegate{
            var info=new FileInfo(file);
            var flags=File.GetAttributes(file);
            row[2]=flags.ToString();row[4]=info.LastWriteTimeUtc.ToString("o");
            if((flags&FileAttributes.ReparsePoint)!=0){row[5]="Skipped link";Note(file,"SKIP",row[5]);return;}
            if((flags&FileAttributes.Directory)!=0){row[5]="Directory";return;}
            row[3]=info.Length.ToString();row[5]="Inventory only";
            string live;
            if(mapped.TryGetValue(file,out live))row[6]=live;
            if(!config||!string.IsNullOrEmpty(row[6]))row[5]="Pending";
            if(config && (info.Name.Equals("SAM",StringComparison.OrdinalIgnoreCase)||info.Name.Equals("SECURITY",StringComparison.OrdinalIgnoreCase))){
                row[5]="Protected metadata only";Note(file,"SKIP",row[5]);
            }
        });
        if(row[5]=="")row[5]="Metadata unavailable";
    }
    internal void FindProfiles(string start){
        var todo=new Stack<string>();todo.Push(start);
        while(todo.Count>0){
            Check();string dir=todo.Pop();Current=dir;
            Probe(dir,delegate{
                foreach(var entry in new DirectoryInfo(dir).EnumerateFileSystemInfos()){
                    Check();
                    if(entry is DirectoryInfo){
                        if((entry.Attributes&FileAttributes.ReparsePoint)!=0)Note(entry.FullName,"SKIP","Directory link");
                        else todo.Push(entry.FullName);
                    }else if(entry.Name.Equals("NTUSER.DAT",StringComparison.OrdinalIgnoreCase)||
                             entry.Name.Equals("UsrClass.dat",StringComparison.OrdinalIgnoreCase))Inventory(entry.FullName,false);
                }
            });
        }
    }
    void Discover(){
        string home=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string config=Path.Combine(Environment.SystemDirectory,"config");
        string users=Path.Combine(Path.GetPathRoot(config),"Users");
        foreach(var name in new[]{"SYSTEM","SOFTWARE","DEFAULT","SAM","SECURITY","COMPONENTS","DRIVERS","ELAM","BCD-Template"})
            mapped[Path.Combine(config,name)]=name=="DEFAULT"?@"HKU\.DEFAULT":@"HKLM\"+name;
        Probe("ProfileList",delegate{
            using(var profiles=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")){
                foreach(string sid in profiles.GetSubKeyNames())using(var k=profiles.OpenSubKey(sid))
                    if(k!=null)MapProfile(k.GetValue("ProfileImagePath") as string,sid);
            }
        });
        MapProfile(home,WindowsIdentity.GetCurrent().User.Value);
        Inventory(Path.Combine(home,"NTUSER.DAT"),false);
        Inventory(Path.Combine(home,classes),false);
        FindProfiles(users);
        if(!users.Equals(@"C:\Users",StringComparison.OrdinalIgnoreCase))FindProfiles(@"C:\Users");
        Probe(config,delegate{foreach(string item in Directory.EnumerateFileSystemEntries(config))Inventory(item,true);});
        string am=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),@"appcompat\Programs\Amcache.hve");
        Inventory(am,true);
        if(CopyEvidence){try{BeginSnapshot();CopyFiles(am);}finally{EndSnapshot();}}Phase="Reading registry";
        Note("File discovery","INFO",files.Count+" entries. Directory links skipped. See Sources.");
    }
    internal void CollectFiles(string[] selected){
        var done=new HashSet<string>(selected,StringComparer.OrdinalIgnoreCase);
        if(done.Contains("HKCU"))done.Add(@"HKU\"+sid);
        foreach(var row in files.Values){
            Check();if(row[5]!="Pending")continue;
            string file=row[0],live=row[6];Current=file;
            bool available=false;
            if(live!=""){
                Probe(live,delegate{
                    using(var key=(live.StartsWith("HKU\\")?Registry.Users:Registry.LocalMachine).OpenSubKey(live.Substring(live.IndexOf('\\')+1)))
                        available=key!=null;
                });
            }
            if(available){
                string root=live.Split('\\')[0];
                if(done.Contains(root)||done.Contains(live)){
                    row[5]="Live source selected";continue;
                }
                long before=Errors;
                Walk(new IntPtr(int.MinValue+Array.IndexOf(Roots,root)),live.Substring(root.Length+1),live,0);
                row[5]=Errors==before?"Read live":"Live with errors";
                done.Add(live);continue;
            }
            if(row[1]=="Config"){
                row[5]="Live key unavailable";Note(file,"ERROR",row[5]);continue;
            }
            row[5]="Offline read failed";
            long prior=Rows;
            try{
                using(var input=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))
                    new HiveReader(this,input).Read(file);
                row[5]="Offline base hive";
            }catch(Exception e){
                if(!(e is HiveException || e is UnauthorizedAccessException || (e is IOException && Rows==prior)))throw;
                row[5]=Rows>prior?"Partial offline read":"Offline read failed";
                row[7]=e.Message;Note(file,"ERROR",e.Message);
            }
        }
        primary=false;
        var cols=new[]{"Path","Scope","Attributes","Bytes","Last write UTC","Coverage","Live key","Details"};
        foreach(var row in files.Values){Check();Write("Hive-files",cols,row);}
    }
}
