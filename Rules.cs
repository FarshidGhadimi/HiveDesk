using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Text.RegularExpressions;

sealed partial class Capture {
    internal static readonly string[] Levels={"Critical","High","Medium","Low","Info"};
    static readonly string[] ruleFields={"RuleId","Version","Family","Default severity","Rationale","MITRE ATT&CK","Known false positive"};
    static readonly string[][] catalog={
        new[]{"HD001","2","Defender","High","Review reduced protection","T1685","Managed antivirus policy"},
        new[]{"HD002","2","IFEO","High","Image execution redirection or verifier","T1546.012","Debugging and compatibility tests"},
        new[]{"HD003","2","SilentProcessExit","Medium","Exit monitor","T1546.012","Crash diagnostics"},
        new[]{"HD004","2","Run","Info","Logon registration","T1547.001","Application startup"},
        new[]{"HD005","2","Winlogon","High","Nonstandard logon command","T1547.004","Kiosk shell"},
        new[]{"HD006","2","LSA","Info","Compare named package to baseline","T1547.002 / T1547.005 / T1556.002","Enterprise identity provider"},
        new[]{"HD007","2","Services","Medium","Inspect service command","T1543.003","Legitimate update service"},
        new[]{"HD008","2","TaskCache","Medium","Inspect scheduled action","T1053.005","Administrative automation"},
        new[]{"HD009","2","COM","Low","Review grouped COM server registrations","T1546.015","User-installed shell extension"},
        new[]{"HD010","1","Verifier exclusion","Critical","Verifier and Defender exclusion refer to same target","T1546.012 / T1685","Controlled compatibility lab"},
        new[]{"HD011","1","Signature correlation","High","Trust failure and user-profile path","T1553.002","Developer build"},
        new[]{"HD012","1","Indicator","Medium","Match a signed data list","Context","Expired indicators or shared infrastructure"}
    };
    static int Rank(string level){return Array.IndexOf(Levels,level);}
    static string[] Rule(string name){return catalog.First(d=>d[2]==name);}
    readonly Dictionary<string,string[]> flags=new Dictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string,string> excluded=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> checkedFamilies=new HashSet<string>();
    void Remember(string[] r,string reference){
        string key=r[0].ToLowerInvariant();
        if(key.Contains(@"\image file execution options\")&&r[1].Equals("GlobalFlag",StringComparison.OrdinalIgnoreCase))
            flags[r[0]]=new[]{r[3],reference};
        if(key.Contains(@"\windows defender\exclusions\paths")&&r[2]!="KEY"&&!string.IsNullOrWhiteSpace(r[1]))excluded[r[1].Trim('"')]=reference;
        if(key.Contains(@"\windows defender"))checkedFamilies.Add("Defender");
        if(key.Contains(@"\image file execution options"))checkedFamilies.Add("IFEO");
        if(key.Contains(@"\silentprocessexit"))checkedFamilies.Add("SilentProcessExit");
        if(key.EndsWith(@"\run")||key.EndsWith(@"\runonce"))checkedFamilies.Add("Run");
        if(key.EndsWith(@"\lsa"))checkedFamilies.Add("LSA");
        if(key.EndsWith(@"\winlogon"))checkedFamilies.Add("Winlogon");
        if(key.Contains(@"\services\"))checkedFamilies.Add("Services");
        if(key.Contains(@"\taskcache\"))checkedFamilies.Add("TaskCache");
        if(key.Contains(@"\clsid\"))checkedFamilies.Add("COM");
    }
    void Finding(string[] r,string reference,string level,string rule,string reason,string tech){
        string[] def=Rule(rule);
        var item=new[]{level,rule,reason,tech,reference,r[0],r[1],r[3],r.Length>6?r[6]:"",def[0],level=="Critical"?"High":level=="Info"?"Low":"Medium",rule=="Run"?"Unknown":"",def[1],def[6]};
        findings.Add(item);
    }
    internal static bool HasFlag(string raw,uint mask){
        uint v;return (raw.StartsWith("0x",StringComparison.OrdinalIgnoreCase)?uint.TryParse(raw.Substring(2),System.Globalization.NumberStyles.HexNumber,null,out v):uint.TryParse(raw,out v))&&(v&mask)!=0;
    }
    void Correlate(){
        foreach(string[] row in findings.ToArray()){
            if(row[1]=="Run"){
                string value;
                if(row[5].EndsWith(@"\Run",StringComparison.OrdinalIgnoreCase)&&approvals.TryGetValue(ApprovalKey(row[5],row[6]),out value)){
                    row[11]=value;row[2]+=" StartupApproved: "+value+".";
                }
            }
            bool verifier=row[1]=="IFEO"&&row[6].Equals("VerifierDlls",StringComparison.OrdinalIgnoreCase);
            if(!verifier&&row[1]!="SilentProcessExit")continue;
            string[] flag;
            var key=Regex.Replace(row[5],@"(?i)\\SilentProcessExit\\",@"\Image File Execution Options\");
            if(flags.TryGetValue(key,out flag)&&HasFlag(flag[0],verifier?256u:512u)){
                row[10]="High";row[4]+=" | "+flag[1];row[2]+=" GlobalFlag bit "+(verifier?"0x100":"0x200")+" present.";
            }
            if(!verifier)continue;
            foreach(string part in Regex.Matches(row[7],@"""[^""]+""|[^\s;,]+").Cast<Match>().Select(m=>m.Value.Trim('"'))){
                foreach(var e in excluded){
                    bool full=e.Key.Equals(part,StringComparison.OrdinalIgnoreCase);
                    if(!full&&!e.Key.EndsWith("\\"+part,StringComparison.OrdinalIgnoreCase))continue;
                    Finding(new[]{row[5],row[6],"",e.Key},row[4]+" | "+e.Value,full&&part.Contains("\\")?"Critical":"High","Verifier exclusion",full&&part.Contains("\\")?"Same module path in VerifierDlls and Defender exclusion.":"Matching module name and exclusion. File identity needs confirmation.","T1546.012 / T1685");
                }
            }
        }
        if(checkedFamilies.Contains("IFEO")&&checkedFamilies.Contains("Defender"))checkedFamilies.Add("Verifier exclusion");
    }
    void SignatureLead(string target,string[] evidence,string reference){
        if(evidence[11]!="Read"||string.IsNullOrEmpty(target))return;
        checkedFamilies.Add("Signature correlation");
        if((evidence[5]??"").StartsWith("Trust result")&&ReviewLocation(target))
            Finding(new[]{"Image",evidence[1],"",target},reference,"High","Signature correlation","Trust validation failed for a user-profile or shared-data path. Confirm permissions and certificate chain.","T1553.002");
    }
    void RuleSummary(){
        foreach(var rule in catalog){
            bool hit=findings.Any(r=>r[9]==rule[0]);
            summaries.Add(new[]{rule[0]+" "+rule[2],hit?"Findings present":checkedFamilies.Contains(rule[2])?"No findings within observed scope":"Not checked"});
        }
    }
    static void RuleSheet(Workbook w){
        w.Start("Rule catalog",ruleFields);foreach(var row in catalog)w.Add(row);
    }
}
