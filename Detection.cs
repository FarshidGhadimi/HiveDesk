using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Collections.Generic;

sealed partial class Capture {
    string winRoot=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    bool domainController;
    readonly Dictionary<string,string> approvals=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string,string[]> recorded=new Dictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    static readonly string[] protections={"disableantispyware","disableantivirus","disablerealtimemonitoring","disablebehaviormonitoring","disableonaccessprotection","disablescanonrealtimeenable","disableioavprotection","disablescriptscanning"};
    internal static bool CommandRisk(string s){
        return Regex.IsMatch(s,@"(?i)https?://|(?:^|\s)[-/](?:enc|encodedcommand)\b|(?:^|[\s\\""'])(?:mshta|wscript|cscript|powershell|pwsh|cmd|regsvr32|rundll32|certutil|msiexec|bitsadmin)(?:\.exe)?(?:[\s""']|$)|\\(?:temp|downloads|public)\\");
    }
    internal static bool Cleanup(string key,string cmd){
        return Regex.IsMatch(key,@"(?i)^HKU\\S-1-5-(18|19|20)\\.*\\RunOnce$")&&
            Regex.IsMatch(cmd,@"(?i)^\s*""?(?:(?:%systemroot%|[a-z]:\\windows)\\system32\\)?cmd(?:\.exe)?""?\s+/c\s+del\s+(?:/[fq]\s+)*""(?:[a-z]:\\|%localappdata%\\)[^""&|<>^*?]*\\Microsoft\\OneDrive\\(?:[\w.-]+\\)*OneDrive[\w.-]*\.(exe|dll|tmp|log)""\s*$")&&!cmd.Contains("..");
    }
    internal static bool PackageKnown(string field,string package,bool dc){
        string p=package.Trim().ToLowerInvariant();
        if(field=="authentication packages")return p=="msv1_0";
        if(field=="notification packages")return p=="scecli"||(dc&&p=="rassfm");
        return new[]{"","kerberos","msv1_0","schannel","wdigest","tspkg","pku2u","cloudap"}.Contains(p);
    }
    internal bool NormalLogin(string field,string value){
        string p=value.Trim().TrimEnd(',').Trim().Trim('"');
        p=Regex.Replace(p,"(?i)%(windir|systemroot)%",m=>winRoot);
        return (field=="shell"&&(p.Equals("explorer.exe",StringComparison.OrdinalIgnoreCase)||p.Equals(winRoot+@"\explorer.exe",StringComparison.OrdinalIgnoreCase)))||
            (field=="userinit"&&p.Equals(winRoot+@"\System32\userinit.exe",StringComparison.OrdinalIgnoreCase));
    }
    static string ApprovalKey(string path,string name){
        var parts=path.ToLowerInvariant().Split('\\');
        string scope=parts[0]=="hku"&&parts.Length>1?"hku\\"+parts[1]:parts[0];
        return scope+"|"+(path.ToLowerInvariant().Contains("wow6432node")||path.EndsWith("Run32",StringComparison.OrdinalIgnoreCase)?"32":"64")+"|"+name;
    }
    internal static string Approval(string hex){
        if(hex.Length<8)return "Unknown";
        switch(hex.Substring(0,8)){case "02000000":case "06000000":return "Enabled";case "03000000":case "07000000":return "Disabled";default:return "Unknown";}
    }
    void CommandLead(string[] r,string reference,bool run){
        string command=r[3],name=r[1],key=r[0];
        bool location=ReviewLocation(command),test=Listed("lists/tools.json",name)||Regex.IsMatch(name,@"(?i)atomic red team|invoke-atomic|mimikatz");
        bool special=CommandRisk(command);
        if(!run&&!location&&!special)return;
        var b=Binary(command,run?"Autorun":"Service configuration",reference);
        string reason=run?"Logon registration.":"Review configured service target.";
        string severity=location||special||test?"Medium":"Info";
        if(run&&Regex.IsMatch(name,@"(?i)^(windows update|microsoft update|windows security|windows defender|onedrive|google chrome)$")&&
            !Regex.IsMatch(command,@"(?i)(\\microsoft\\|\\google\\chrome\\|\\windows\\system32\\securityhealthsystray\.exe)")){
            severity="Medium";reason+=" Display label does not match expected product location.";
        }
        if(location)reason+=" User-profile or shared-data path.";
        if(special)reason+=" Interpreter, system utility, URL or encoded command.";
        if(test)reason+=" Recognized test or tooling label.";
        bool missing=b[11]!=null&&b[11]!="Read"&&(b[11].StartsWith("Missing:")||Regex.IsMatch(b[11],"(?i)could not find|cannot find"));
        if(missing&&location){severity="High";reason+=" Target missing at collection.";}
        else if(Cleanup(key,command)){severity="Info";reason="Narrow OneDrive cleanup in a system account RunOnce.";}
        else if(!run&&Trusted(b[5])&&(b[6]??"").IndexOf("Microsoft",StringComparison.OrdinalIgnoreCase)>=0&&Regex.IsMatch(b[3]??"",@"(?i)^[A-Z]:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\[\w.-]+\\(MsMpEng|MpDefenderCoreService)\.exe$")&&!special){
            severity="Info";reason="Trusted Microsoft Defender platform image at expected path.";
        }
        Finding(r,reference,severity,run?"Run":"Services",reason,run?"T1547.001":"T1543.003");
    }
    void LoadRecorded(string reg,string srv){
        winRoot=@"C:\Windows";
        foreach(string folder in new[]{reg,srv}){
            var meta=Path.Combine(folder,"Summary.jsonl");
            if(File.Exists(meta))foreach(var line in File.ReadLines(meta)){
                var o=Results.Parse(line);if(o["Field"]=="Windows directory")winRoot=o["Value"];
                if(o["Field"]=="Domain controller")domainController=o["Value"]=="True";
            }
            var binary=Path.Combine(folder,"Binaries.jsonl");
            if(File.Exists(binary))foreach(var line in File.ReadLines(binary)){
                var row=Results.Values(Results.Parse(line),binCols);
                if(!string.IsNullOrEmpty(row[2]))recorded[row[2]]=row;
            }
        }
        string data=Path.Combine(reg,"HKLM.jsonl");
        if(File.Exists(data))foreach(var line in File.ReadLines(data)){
            if(line.IndexOf("SystemRoot\"",StringComparison.OrdinalIgnoreCase)<0)continue;
            var r=Results.Values(Results.Parse(line),Reg);
            if(r[0].EndsWith(@"\Windows NT\CurrentVersion",StringComparison.OrdinalIgnoreCase)&&r[1]=="SystemRoot"){winRoot=r[3];break;}
        }
    }
}
