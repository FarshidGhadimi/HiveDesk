using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.ComponentModel;
using Microsoft.Win32;

sealed partial class Capture {
    // The original display string stays in Reg display. Only independently resolved
    // resources can confirm agreement with a WMI or SCM display name.
    internal static string EmbeddedDisplay(string raw){
        if(string.IsNullOrEmpty(raw)||raw[0]!='@')return "";
        int split=raw.IndexOf(';');
        return split>0?raw.Substring(split+1).Trim():"";
    }
    static bool Plain(string text){return !string.IsNullOrWhiteSpace(text)&&!text.TrimStart().StartsWith("@");}
    internal static string BestDisplay(string[] r,out string source){
        if(Plain(r[32])){source=string.IsNullOrEmpty(r[35])?"Localized registry":r[35];return r[32];}
        if(Plain(r[22])){source="Registry";return r[22];}
        string fallback=EmbeddedDisplay(r[22]);
        if(Plain(fallback)){source="Embedded fallback";return fallback;}
        if(Plain(r[15])&&r[15]==r[1]){source="SCM + WMI";return r[15];}
        if(Plain(r[15])){source="SCM";return r[15];}
        if(Plain(r[1])){source="WMI";return r[1];}
        source="Service identifier only";return r[0];
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr LoadLibraryEx(string path,IntPtr reserved,uint flags);
    [DllImport("kernel32.dll")]static extern bool FreeLibrary(IntPtr h);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]
    static extern int LoadString(IntPtr module,uint index,StringBuilder buffer,int length);
    static string ReadLocalResource(string file,uint id){
        // LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE, no initializer.
        var module=LoadLibraryEx(file,IntPtr.Zero,0x22);
        if(module==IntPtr.Zero)return "";
        try{
            var b=new StringBuilder(32768);
            return LoadString(module,id,b,b.Capacity)>0?b.ToString():"";
        }finally{FreeLibrary(module);}
    }
    internal static string LocalResourcePath(string raw){
        if(string.IsNullOrWhiteSpace(raw)||!raw.StartsWith("@"))return "";
        string p=Expand(raw.Substring(1).Split(',')[0].Trim().Trim('"'));
        if(p==""||p.Contains("..")||p.Contains("/")||p.Contains("%"))return "";
        if(!p.Contains("\\")&&!p.Contains(":"))p=Path.Combine(Environment.SystemDirectory,p);
        if(p.Length<3||p[1]!=':'||p[2]!='\\'||p.Substring(2).Contains(":"))return "";
        if(!Path.GetPathRoot(p).Equals(Path.GetPathRoot(Environment.SystemDirectory),StringComparison.OrdinalIgnoreCase))return "";
        return Path.GetFullPath(p);
    }
    void ReadDisplay(RegistryKey k,string[] f){
        string raw=f[22];
        if(string.IsNullOrWhiteSpace(raw)||!raw.StartsWith("@"))return;
        if(!String.Equals(raw,Convert.ToString(k.GetValue("DisplayName","",RegistryValueOptions.DoNotExpandEnvironmentNames)),StringComparison.Ordinal)){
            Note("Display / "+f[0],"ERROR","DisplayName changed during capture");return;
        }
        string path=LocalResourcePath(raw);
        string name=raw.Substring(1).Split(',')[0].Trim().Trim('"');
        bool bare=!name.Contains("\\")&&!name.Contains("/")&&!name.Contains(":");
        int rc=-1;
        if(path!=""&&!name.EndsWith(".inf",StringComparison.OrdinalIgnoreCase)){
            var text=new StringBuilder(32768);int required;
            rc=RegLoadMUIString(k.Handle.DangerousGetHandle(),"DisplayName",text,text.Capacity*2,out required,0,bare?Environment.SystemDirectory+"\\":null);
            if(rc==0&&Plain(text.ToString())){
                f[32]=text.ToString();f[35]=bare?"MUI / System32":"MUI / registry";return;
            }
            int comma=raw.IndexOf(',');uint number;
            if(comma>0&&uint.TryParse(raw.Substring(comma+1).Split(';')[0].Trim().TrimStart('-'),out number)&&number<65536&&
               path.StartsWith(Environment.SystemDirectory+"\\",StringComparison.OrdinalIgnoreCase)){
                string local=ReadLocalResource(path,number);
                if(Plain(local)){f[32]=local;f[35]="System32 resource";return;}
            }
        }
        string fallback=EmbeddedDisplay(raw);
        if(Plain(fallback)){
            f[32]=fallback;f[35]="Embedded fallback";
            Note("Display / "+f[0],"INFO","Registry fallback text retained");return;
        }
        string source;
        string best=BestDisplay(f,out source);
        f[35]=source;
        string detail=(rc<0?"Resource outside local scope":rc==0?"No localized text":"MUI ["+rc+"] "+new Win32Exception(rc).Message)+". Display from "+source+": "+best+". Registry translation not independently verified.";
        Note("Display / "+f[0],source=="Service identifier only"?"ERROR":"PARTIAL",detail);
    }

    [StructLayout(LayoutKind.Sequential)]
    struct FailureActions {public uint Reset;public IntPtr Reboot,Command;public uint Count;public IntPtr Actions;}
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool QueryServiceConfig2(IntPtr svc,int info,IntPtr data,int size,out int required);
    internal static string FailurePlan(string name){
        var scm=OpenSCManager(null,null,1);if(scm==IntPtr.Zero)throw new Win32Exception();
        try{
            var h=OpenService(scm,name,1);if(h==IntPtr.Zero)throw new Win32Exception();
            try{
                IntPtr p=Marshal.AllocHGlobal(8192);
                try{
                    int required;
                    if(!QueryServiceConfig2(h,2,p,8192,out required))throw new Win32Exception();
                    var f=(FailureActions)Marshal.PtrToStructure(p,typeof(FailureActions));
                    if(f.Count==0)return "No actions";
                    long off=f.Actions.ToInt64()-p.ToInt64();
                    if(off<0||off+8L*f.Count>8192)throw new InvalidDataException("Invalid action list");
                    var types=new List<string>();
                    for(int i=0;i<f.Count;i++){
                        int t=Marshal.ReadInt32(f.Actions,i*8);
                        types.Add(t==0?"None":t==1?"Restart":t==2?"Reboot":t==3?"Run command":"Unknown");
                    }
                    return string.Join(" / ",types);
                }finally{Marshal.FreeHGlobal(p);}
            }finally{CloseServiceHandle(h);}
        }finally{CloseServiceHandle(scm);}
    }
    internal static IEnumerable<string> ScriptCandidates(string command,string servicePath){
        if(string.IsNullOrWhiteSpace(command))yield break;
        string name=command.Trim().Trim('"');
        if(!System.Text.RegularExpressions.Regex.IsMatch(name,@"^[A-Za-z0-9._ -]+\.(cmd|bat|ps1|exe)$",System.Text.RegularExpressions.RegexOptions.IgnoreCase))yield break;
        var dirs=new List<string>{Environment.SystemDirectory,Environment.GetFolderPath(Environment.SpecialFolder.Windows)};
        try{string hostPath=Resolve(servicePath);if(!string.IsNullOrEmpty(hostPath))dirs.Add(Path.GetDirectoryName(hostPath));}catch(Exception){}
        dirs.AddRange((Environment.GetEnvironmentVariable("Path",EnvironmentVariableTarget.Machine)??"").Split(';'));
        var done=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var dir in dirs){
            string d=Expand(dir.Trim().Trim('"'));
            if(d.Length<3||d[1]!=':'||d[2]!='\\'||d.Contains("%")||d.IndexOfAny(Path.GetInvalidPathChars())>=0)continue;
            string result=null;
            try{result=Resolve("\""+Path.Combine(d,name)+"\"");}catch(Exception){}
            if(!string.IsNullOrEmpty(result)&&done.Add(result))yield return result;
        }
    }
    void InspectFailure(string[] f,string reference){
        string cmd=f[27];
        if(string.IsNullOrWhiteSpace(cmd)||cmd.Trim().Equals("not used",StringComparison.OrdinalIgnoreCase))return;
        f[36]="Unknown";
        Probe("Failure actions / "+f[0],()=>f[36]=FailurePlan(f[0]));
        if(!System.Text.RegularExpressions.Regex.IsMatch(cmd.Trim().Trim('"'),@"^[A-Za-z0-9._ -]+\.(cmd|bat|ps1|exe)$",System.Text.RegularExpressions.RegexOptions.IgnoreCase)){
            var b=Binary(cmd,"FailureCommand",reference);f[37]=b[3]??b[11];return;
        }
        var found=new List<string>(ScriptCandidates(cmd,f[5]));
        foreach(var file in found)Binary("\""+file+"\"","FailureCommand candidate",reference);
        if(found.Count>0){
            f[37]="Candidate only: "+string.Join(" | ",found);
            Note("FailureCommand / "+f[0],"INFO",f[37]);return;
        }
        f[37]="No file located in host, Windows, System32 or local machine PATH directories";
        string info=cmd+" is relative. "+f[37]+". SCM actions: "+f[36]+". No hash available.";
        bool inactive=!f[36].Contains("Run command")&&!f[36].Contains("Unknown");
        Note("FailureCommand / "+f[0],inactive?"PARTIAL":"ERROR",info);
        Write("Binaries",binCols,reference,"FailureCommand",cmd,"","","","","","","","",info);
    }
}
