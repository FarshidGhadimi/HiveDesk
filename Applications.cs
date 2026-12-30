using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using Microsoft.Win32;

sealed partial class Capture {
    internal static readonly string[] AppCols={"Name","Version","Publisher","Install location","Install date","Scope","Architecture","Sources","Product ID","System component","Display icon","Uninstall command","Reference","Source path"};
    readonly List<string[]> programs=new List<string[]>();
    readonly Dictionary<string,string[]> programIds=new Dictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    void ProgramRow(string[] row,string location=""){
        Array.Resize(ref row,AppCols.Length);row[13]=location==""?row[7]+" / "+row[8]:location;
        Check();Current=row[0];
        row[12]=Write("Application-sources",AppCols.Take(12).ToArray(),row);
        string key=row[5]+"|"+row[8];
        Guid guid;string[] prior;
        if(!Guid.TryParse(row[8],out guid))key+="|"+row[0]+"|"+row[1]+"|"+row[6]+"|"+row[3];
        if(programIds.TryGetValue(key,out prior)){
            if(!prior[7].Split('|').Contains(row[7]))prior[7]+="|"+row[7];
            prior[12]+=" | "+row[12];if(prior[13]!=row[13])prior[13]+=" | "+row[13];
            for(int i=0;i<12;i++)if(string.IsNullOrEmpty(prior[i]))prior[i]=row[i];
        }else{programs.Add(row);programIds[key]=row;}
        Rows++;
    }
    static string Value(RegistryKey k,string name){return Convert.ToString(k.GetValue(name,"",RegistryValueOptions.DoNotExpandEnvironmentNames));}
    void Uninstall(RegistryKey root,string path,string scope,string arch){
        using(var uninstall=root.OpenSubKey(path)){
            if(uninstall==null)return;
            foreach(string id in uninstall.GetSubKeyNames())Probe(uninstall.Name+"\\"+id,delegate{
                using(var k=uninstall.OpenSubKey(id)){
                    if(k==null)throw new IOException("Registration disappeared");
                    string name=Value(k,"DisplayName");
                    if(name=="")name=Value(k,"QuietDisplayName");
                    if(name=="")name="[No display name] "+id;
                    ProgramRow(new[]{name,Value(k,"DisplayVersion"),Value(k,"Publisher"),Value(k,"InstallLocation"),Value(k,"InstallDate"),scope,arch,"Uninstall",id,Value(k,"SystemComponent"),Value(k,"DisplayIcon"),Value(k,"UninstallString"),""},k.Name);
                }
            });
        }
    }
    void Registrations(){
        const string suffix=@"Microsoft\Windows\CurrentVersion\Uninstall";
        foreach(RegistryView view in Environment.Is64BitOperatingSystem?new[]{RegistryView.Registry64,RegistryView.Registry32}:new[]{RegistryView.Registry32}){
            Probe("HKLM "+view,delegate{
                using(var machine=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,view))Uninstall(machine,@"SOFTWARE\"+suffix,"Machine",view==RegistryView.Registry64?"64-bit view":"32-bit view");
            });
        }
        foreach(string user in Registry.Users.GetSubKeyNames().Where(x=>!x.EndsWith("_Classes",StringComparison.OrdinalIgnoreCase))){
            foreach(var prefix in new[]{@"\Software\",@"\Software\WOW6432Node\"}){
                Probe(user+prefix,()=>Uninstall(Registry.Users,user+prefix+suffix,user,prefix.Length>12?"32-bit view":"Native view"));
            }
        }
        Note("User registrations","INFO","Loaded HKU profiles, including current user. Unloaded profiles are not counted.");
    }
    [DllImport("msi.dll",CharSet=CharSet.Unicode)]
    static extern uint MsiEnumProductsEx(string product,string user,uint context,uint index,StringBuilder code,out uint installed,StringBuilder sid,ref uint length);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)]
    static extern uint MsiGetProductInfoEx(string product,string user,uint context,string field,StringBuilder value,ref uint len);
    static string MsiField(string code,string user,uint context,string field){
        var b=new StringBuilder(32768);uint size=(uint)b.Capacity;
        return MsiGetProductInfoEx(code,user,context,field,b,ref size)==0?b.ToString():"";
    }
    void Installer(uint context,string user){
        for(uint i=0;;i++){
            Check();uint actual,len=512;
            var code=new StringBuilder(39);var owner=new StringBuilder(512);
            uint rc=MsiEnumProductsEx(null,user,context,i,code,out actual,owner,ref len);
            if(rc==259)break;
            if(rc!=0)throw new System.ComponentModel.Win32Exception((int)rc);
            string id=code.ToString(),account=actual==4?null:owner.ToString();
            Func<string,string> field=x=>MsiField(id,account,actual,x);
            string name=field("InstalledProductName");
            if(name==""){Note("MSI "+id,"SKIP","Advertised or missing installed product name");continue;}
            ProgramRow(new[]{name,field("VersionString"),field("Publisher"),field("InstallLocation"),field("InstallDate"),account??"Machine","","Windows Installer",id,"","","",""});
        }
    }
    void Packages(){
        // Read deployment registrations, including framework packages. No install or repair calls.
        const string path=@"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";
        using(var root=Registry.LocalMachine.OpenSubKey(path)){
            if(root==null)throw new IOException("AppX deployment store unavailable");
            foreach(string full in root.GetSubKeyNames())Probe("AppX "+full,delegate{
                var pieces=full.Split('_');
                string location="",publisher="",name=pieces[0],version=pieces.Length>1?pieces[1]:"",arch=pieces.Length>2?pieces[2]:"";
                using(var key=root.OpenSubKey(full)){
                    if(key!=null){
                        string manifest=Value(key,"Path");
                        if(manifest!="")location=Path.GetDirectoryName(manifest);
                    }
                }
                using(var app=Registry.ClassesRoot.OpenSubKey(@"Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages\"+full)){
                    if(app!=null){
                        publisher=Value(app,"Publisher");
                        if(location=="")location=Value(app,"PackageRootFolder");
                    }
                }
                ProgramRow(new[]{name,version,publisher,location,"","Machine deployment",arch,"AppX store",full,"","","",""},root.Name+"\\"+full);
            });
        }
    }
    void UserPackages(){
        const string suffix=@"\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
        foreach(string user in Registry.Users.GetSubKeyNames().Where(x=>x.EndsWith("_Classes",StringComparison.OrdinalIgnoreCase))){
            Probe("AppX "+user,delegate{
                using(var root=Registry.Users.OpenSubKey(user+suffix)){
                    if(root==null)return;
                    foreach(string id in root.GetSubKeyNames())Probe("Package "+id,delegate{
                        using(var k=root.OpenSubKey(id)){
                            if(k==null)return;
                            var p=id.Split('_');
                            ProgramRow(new[]{p[0],p.Length>1?p[1]:"",Value(k,"Publisher"),Value(k,"PackageRootFolder"),"",user.Substring(0,user.Length-8),p.Length>2?p[2]:"","AppX user",id,"","","",""},k.Name);
                        }
                    });
                }
            });
        }
    }
    void CollectPrograms(){
        Phase="Uninstall registrations";Probe("Registry programs",Registrations);
        Phase="Windows Installer";Probe("Machine MSI",()=>Installer(4,null));Probe("User MSI",()=>Installer(3,"S-1-1-0"));
        Phase="AppX registrations";Probe("AppX deployment",Packages);Probe("User packages",UserPackages);
        programs.Sort((x,y)=>StringComparer.OrdinalIgnoreCase.Compare(x[0],y[0]));
        foreach(var p in programs)Write("InstalledApps",AppCols,p);
        summaries.Add(new[]{"Application registrations",programs.Count.ToString()});
        summaries.Add(new[]{"Scope","Registered applications, MSI products and AppX packages. Counts can include components, updates and different user scopes."});
        if(programs.Count==0)Note("Applications","ERROR","No registrations returned");
    }
}
