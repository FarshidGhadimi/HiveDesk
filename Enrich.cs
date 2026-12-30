using System;
using System.IO;
using System.Text;
using System.Runtime.InteropServices;
using System.Linq;
using System.Management;
using System.ServiceProcess;
using System.Collections.Generic;
using Microsoft.Win32;

sealed partial class Capture {
    readonly Dictionary<string,string> owners=new Dictionary<string,string>();
    readonly List<string[]> serviceSummary=new List<string[]>();
    void Owners(){
        var queried=new HashSet<string>();
        using(var query=new ManagementObjectSearcher("SELECT * FROM Win32_Process"))
        using(var results=query.Get()){
            var wanted=new HashSet<string>(services.Values.Select(f=>f[6]));
            foreach(ManagementObject process in results)using(process){
                string pid=Convert.ToString(process["ProcessId"]);if(pid=="0"||!wanted.Contains(pid))continue;
                queried.Add(pid);
                processes[pid]=new[]{Convert.ToString(process["Name"]),Convert.ToString(process["ExecutablePath"]),""};
                Probe("Created / PID "+pid,delegate{
                    string stamp=Convert.ToString(process["CreationDate"]);
                    if(stamp!="")processes[pid][2]=ManagementDateTimeConverter.ToDateTime(stamp).ToUniversalTime().ToString("o");
                });
                Probe("Owner of PID "+pid,delegate{
                    using(var result=process.InvokeMethod("GetOwner",null,null)){
                        int code=Convert.ToInt32(result["ReturnValue"]);
                        if(code!=0)throw new IOException("GetOwner "+code+(code==2?" (access denied)":code==3?" (insufficient privilege)":""));
                        owners[pid]=result["Domain"]+@"\"+result["User"];
                    }
                });
            }
        }
        foreach(var pid in services.Values.Select(f=>f[6]).Distinct())
            if(!string.IsNullOrEmpty(pid)&&pid!="0"&&!queried.Contains(pid))Note("PID "+pid,"ERROR","Process not present in WMI snapshot");
    }
    void Details(RegistryKey k,string[] f){
        var ext=serviceExtras[f[0]]=new string[8];
        ext[6]=string.Join(" | ",k.GetValue("RequiredPrivileges") as string[]??new string[0]);
        ext[7]=string.Join(" | ",k.GetValue("DependOnService") as string[]??new string[0]);
        long time;
        int code=RegQueryInfoKey(k.Handle.DangerousGetHandle(),IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out time);
        if(code==0)f[30]=Stamp(time);else Note(k.Name,"ERROR","Key time error "+code);
        f[27]=Convert.ToString(k.GetValue("FailureCommand","",RegistryValueOptions.DoNotExpandEnvironmentNames));
        using(var p=k.OpenSubKey("Parameters"))
            f[26]=Convert.ToString((p??k).GetValue("ServiceDll",k.GetValue("ServiceDll",""),RegistryValueOptions.DoNotExpandEnvironmentNames));
        using(var triggers=k.OpenSubKey("TriggerInfo")){
            if(triggers==null)return;
            var parts=new List<string>();
            foreach(string sub in triggers.GetSubKeyNames())using(var t=triggers.OpenSubKey(sub)){
                if(t==null)continue;
                byte[] guid=t.GetValue("GUID") as byte[];
                parts.Add(sub+" type="+t.GetValue("Type")+" action="+t.GetValue("Action")+" "+(guid!=null&&guid.Length==16?new Guid(guid).ToString():""));
            }
            f[28]=string.Join(" | ",parts);
        }
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern int RegLoadMUIString(IntPtr key,string name,StringBuilder buffer,int bytes,out int needed,int flags,string directory);
    static string InfFallback(string raw){
        if(string.IsNullOrEmpty(raw)||!raw.StartsWith("@"))return "";
        int separator=raw.IndexOf(';');
        return separator>0&&raw.IndexOf(".inf,",StringComparison.OrdinalIgnoreCase)>0?raw.Substring(separator+1).Trim():"";
    }
    static string StartLabel(string n){
        int value;return int.TryParse(n,out value)&&value>=0&&value<=4?new[]{"Boot","System","Auto","Manual","Disabled"}[value]:n;
    }
    static string Norm(string text){
        return Expand(text).Trim('"',' ').Replace("\"","").Replace(" ","").ToLowerInvariant().Replace(@"ntauthority\system","localsystem").Replace(@"ntauthority\localservice","localservice").Replace(@"ntauthority\networkservice","networkservice");
    }
    static string CompareText(string value,string targetWindows){
        if(string.IsNullOrEmpty(targetWindows))return Norm(value);
        string p=System.Text.RegularExpressions.Regex.Replace(value??"",@"(?i)%(windir|systemroot)%",m=>targetWindows);
        p=System.Text.RegularExpressions.Regex.Replace(p,@"(?i)^\\SystemRoot\\",m=>targetWindows+"\\");
        if(p.StartsWith("system32\\",StringComparison.OrdinalIgnoreCase))p=targetWindows+"\\"+p;
        return p.Trim().Replace("\"","").Replace(" ","").ToLowerInvariant().Replace(@"ntauthority\system","localsystem").Replace(@"ntauthority\localservice","localservice").Replace(@"ntauthority\networkservice","networkservice");
    }
    internal static string Compare(string[] f,bool driver,string targetWindows=null){
        var changes=new List<string>();var why=new List<string>();
        string regStart=StartLabel(f[19]);
        if(driver&&!string.IsNullOrEmpty(f[33])&&StartLabel(f[33])==f[3]&&regStart!=f[3]){
            why.Add("Base "+regStart+", StartOverride 0 = "+f[33]+" agrees with WMI "+f[3]);
            regStart=f[3];
        }
        bool indirect=(f[22]??"").StartsWith("@");
        if(indirect&&string.IsNullOrEmpty(f[32]))f[32]=InfFallback(f[22]);
        if(indirect&&!string.IsNullOrEmpty(f[32])&&f[32]==InfFallback(f[22]))why.Add("Embedded INF display text");
        string display=indirect?f[32]:f[22];
        bool unresolved=indirect&&string.IsNullOrWhiteSpace(display)&&!string.IsNullOrEmpty(f[1]);
        if(indirect&&f[22]==f[1]&&!string.IsNullOrEmpty(display))why.Add("WMI returned raw resource text. Independent comparison unavailable.");
        if(unresolved)why.Add("Indirect display not verified. Raw string retained.");
        if(f[35]=="Embedded fallback")why.Add("Embedded label used.");
        if(unresolved&&f[35]!=null)why.Add("Display from "+f[35]);
        string[] labels={"SCM state","SCM display","Reg start","Reg image","Reg account","Reg display"};
        string[] observed={f[14],f[15],regStart,f[20],f[21],display};
        string[] baseline={f[2],f[1],f[3],f[5],f[4],f[1]};
        for(int i=0;i<observed.Length;i++){
            if(i==5&&indirect&&f[22]==f[1])continue;
            if(!string.IsNullOrEmpty(observed[i])&&!string.IsNullOrEmpty(baseline[i])&&CompareText(observed[i],targetWindows)!=CompareText(baseline[i],targetWindows))
                changes.Add(labels[i]+" = "+observed[i]);
        }
        f[31]=string.Join(" | ",changes);f[34]=string.Join(" | ",why);
        if(indirect&&f[22]==f[1])unresolved=true;
        f[23]=f[13]==null&&f[12]==null&&f[16]==null?"Registry only":(!driver&&f[13]!=f[16])||f[12]!=f[13]||f[17]==null||changes.Count>0?"Review":unresolved?"Unresolved":"Matched";
        return regStart;
    }
    void FinishService(string[] f){
        string account;
        if(!string.IsNullOrEmpty(f[6])&&f[6]!="0"){
            if(owners.TryGetValue(f[6],out account))f[25]=account;
            else f[25]="Unavailable";
        }
        if(f[12]!=null||f[13]!=null)Probe("Service SDDL "+f[0],delegate{f[29]=Sddl(f[0]);});
        int type;
        bool driver=f[24]=="Driver"||(int.TryParse(f[18],out type)&&(type&15)!=0);
        f[24]=driver?"Driver":"Service";
        string regStart=Compare(f,driver);
        if(f[0].Equals("WinDefend",StringComparison.OrdinalIgnoreCase))defenderState=f[2]??f[14];
        string reference="Services.jsonl#"+(PrimaryRows+1);
        InspectFailure(f,reference);
        Emit(f);
        reference=lastRef;
        if(f[0].Equals("WinDefend",StringComparison.OrdinalIgnoreCase))defenderServiceRef=reference;
        var bin=Binary(string.IsNullOrEmpty(f[5])?f[20]:f[5],f[24],reference);
        
        SummaryRow(f,regStart,reference,bin);
        if(!string.IsNullOrEmpty(f[5])&&Norm(f[5])!=Norm(f[20]))Binary(f[20],"Registry image",reference);
        var dll=Binary(f[26],"ServiceDll",reference);
        string[] ext;
        if(!serviceExtras.TryGetValue(f[0],out ext))serviceExtras[f[0]]=ext=new string[8];
        ext[0]=bin[3];ext[1]=bin[7];ext[2]=bin[8];ext[3]=bin[9];ext[4]=dll[4];ext[5]=dll[5];
    }
    void SummaryRow(string[] f,string regStart,string reference,string[] bin){
        string from;string shown=BestDisplay(f,out from);
        serviceSummary.Add(new[]{f[0],f[24],f[2]??f[14],string.IsNullOrEmpty(f[4])?f[21]:f[4],f[25],f[6],f[3]??regStart,f[23],f[31],f[30],reference,bin[4],bin[5],bin[6],f[34],shown,from,f[36],f[37]});
    }
}
