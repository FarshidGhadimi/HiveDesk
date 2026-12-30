using System;
using System.IO;
using System.Linq;
using System.Management;
using System.Collections.Generic;
using Microsoft.Win32;

sealed partial class Capture {
    internal static readonly string[] StartupCols={"Name","Scope","Mechanism","StartupApproved state","Command","Source path","Sources","Key or file modified UTC","Reference","Approval bytes","Account","File SHA-256"};
    readonly SortedDictionary<string,string[]> startupRows=new SortedDictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    static string StartKey(string scope,string kind,string name){return scope+"\0"+kind+"\0"+name;}
    string[] StartupItem(string scope,string kind,string name,string command,string path,string source){
        Check();Current=path;
        string key=StartKey(scope,kind,name);
        string[] row;
        if(!startupRows.TryGetValue(key,out row)){
            row=Enumerable.Repeat("",StartupCols.Length).ToArray();
            row[0]=name;row[1]=scope;row[2]=kind;row[3]="Unknown";startupRows.Add(key,row);Rows++;
        }
        if(!string.IsNullOrEmpty(command)&&row[4]!=command)row[4]+=(row[4]==""?"":"\n")+command;
        if(!row[5].Split('\n').Contains(path))row[5]+=(row[5]==""?"":"\n")+path;
        if(!row[6].Split('|').Contains(source))row[6]+=(row[6]==""?"":"|")+source;
        string link=Write("Startup-sources",new[]{"Name","Scope","Mechanism","Command","Path","Method"},name,scope,kind,command,path,source);
        row[8]+=(row[8]==""?"":" | ")+link;
        return row;
    }
    void StartupRegistry(RegistryKey root,string scope,string prefix){
        const string cv=@"Microsoft\Windows\CurrentVersion\";
        foreach(string area in new[]{"Run","RunOnce",@"Policies\Explorer\Run","RunOnceEx",@"Explorer\StartupApproved\Run",@"Explorer\StartupApproved\Run32",@"Explorer\StartupApproved\StartupFolder"}){
            bool approval=area.Contains("StartupApproved");
            foreach(string view in new[]{@"Software\",@"Software\WOW6432Node\"}){
                if(approval&&view.Contains("WOW"))continue;
                string path=prefix+view+cv+area;
                Probe(root.Name+"\\"+path,delegate{
                    using(var key=root.OpenSubKey(path)){
                        if(key==null)return;
                        string kind=approval?Path.GetFileName(area):area+(view.Contains("WOW")?"32":"");
                        foreach(string name in key.GetValueNames())Probe(key.Name+"\\"+name,delegate{
                            object val=key.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
                            if(val==null)throw new IOException("Registration disappeared");
                            byte[] bytes=val as byte[];
                            string raw=bytes!=null?BitConverter.ToString(bytes).Replace("-",""):val is string[]?string.Join(" | ",(string[])val):val.ToString();
                            var r=StartupItem(scope,kind,name,approval?"":raw,key.Name,approval?"StartupApproved":"Registry");
                            if(approval){r[3]=Approval(raw);r[9]=raw;}
                            else{
                                long ft;
                                int rc=RegQueryInfoKey(key.Handle.DangerousGetHandle(),IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out ft);
                                if(rc==0)r[7]=Stamp(ft);else Note(key.Name,"PARTIAL","Key modified time unavailable: "+rc);
                            }
                        });
                    }
                });
            }
        }
    }
    void StartupFolder(string folder,string scope){
        Probe(string.IsNullOrEmpty(folder)?"Startup folder / "+scope:folder,delegate{
            if(string.IsNullOrEmpty(folder)||folder.StartsWith(@"\\")||!Path.IsPathRooted(folder))throw new IOException("No local startup folder");
            for(var parent=new DirectoryInfo(folder);parent!=null;parent=parent.Parent)
                if((File.GetAttributes(parent.FullName)&FileAttributes.ReparsePoint)!=0)throw new IOException("Linked directory skipped");
            foreach(var file in Directory.EnumerateFiles(folder)){
                if(Path.GetFileName(file).Equals("desktop.ini",StringComparison.OrdinalIgnoreCase))continue;
                Probe(file,delegate{
                    var r=StartupItem(scope,"StartupFolder",Path.GetFileName(file),"",file,"Startup folder");
                    if((File.GetAttributes(file)&FileAttributes.ReparsePoint)!=0){Note(file,"SKIP","Linked file");return;}
                    r[7]=File.GetLastWriteTimeUtc(file).ToString("o");r[11]=Hash(file);
                });
            }
        });
    }
    void StartupWmi(){
        using(var q=new ManagementObjectSearcher("SELECT * FROM Win32_StartupCommand"))
        using(var items=q.Get())foreach(ManagementObject obj in items)using(obj){
            string loc=Convert.ToString(obj["Location"]),name=Convert.ToString(obj["Name"]),cmd=Convert.ToString(obj["Command"]),user=Convert.ToString(obj["UserSID"]);
            string scope=loc.StartsWith("HKLM",StringComparison.OrdinalIgnoreCase)||loc.StartsWith("Common",StringComparison.OrdinalIgnoreCase)?"Machine":user;
            if(loc.StartsWith(@"HKU\",StringComparison.OrdinalIgnoreCase))scope=loc.Split('\\')[1];
            if(loc.StartsWith(@"HKCU\",StringComparison.OrdinalIgnoreCase))scope=sid;
            string kind=loc.IndexOf("Startup",StringComparison.OrdinalIgnoreCase)>=0?"StartupFolder":loc.IndexOf(@"Policies\Explorer\Run",StringComparison.OrdinalIgnoreCase)>=0?@"Policies\Explorer\Run":Path.GetFileName(loc);
            if(loc.IndexOf("Wow6432Node",StringComparison.OrdinalIgnoreCase)>=0)kind+="32";
            var matches=startupRows.Values.Where(x=>x[1]==scope&&
                (x[2].Equals(kind,StringComparison.OrdinalIgnoreCase)||x[2]==kind+"32")&&
                (x[0].Equals(name,StringComparison.OrdinalIgnoreCase)||kind=="StartupFolder"&&Path.GetFileNameWithoutExtension(x[0]).Equals(name,StringComparison.OrdinalIgnoreCase))).ToArray();
            if(matches.Length==0&&kind=="StartupFolder"){
                matches=startupRows.Values.Where(x=>x[2]=="StartupFolder"&&(scope==""||x[1]==scope)&&
                    Path.GetFileNameWithoutExtension(x[0]).Equals(Path.GetFileNameWithoutExtension(name),StringComparison.OrdinalIgnoreCase)).ToArray();
                if(matches.Length==1)scope=matches[0][1];
            }
            if(matches.Length==1){kind=matches[0][2];name=matches[0][0];}
            var r=StartupItem(scope,kind,name,cmd,loc,"Win32_StartupCommand");
            r[10]=Convert.ToString(obj["User"]);
        }
    }
    void CollectStartup(){
        Phase="Startup registrations";
        StartupRegistry(Registry.LocalMachine,"Machine","");
        Probe("HKU startup registrations",delegate{
            foreach(var id in Registry.Users.GetSubKeyNames().Where(x=>!x.EndsWith("_Classes",StringComparison.OrdinalIgnoreCase)))StartupRegistry(Registry.Users,id,id+"\\");
        });
        Phase="Startup folders";
        StartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup),sid);
        StartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),"Machine");
        Phase="Windows startup commands";Probe("Win32_StartupCommand",StartupWmi);
        foreach(var row in startupRows.Values)Write("Startup",StartupCols,row);
        summaries.Add(new[]{"Sources",@"HKLM and loaded HKU profiles, Run, RunOnce, RunOnceEx values, Policies\Explorer\Run, StartupApproved, native and WOW6432Node, Win32_StartupCommand"});
        summaries.Add(new[]{"User Startup",Environment.GetFolderPath(Environment.SpecialFolder.Startup)});
        summaries.Add(new[]{"Common Startup",Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)});
        summaries.Add(new[]{"State","StartupApproved is a recorded preference. Approval-only entries may be stale. Shortcuts are never executed."});
    }
}
