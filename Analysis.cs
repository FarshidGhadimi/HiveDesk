using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Collections.Generic;

sealed partial class Capture {
    internal static readonly string[] FindingCols={"Severity","Rule","Reason","MITRE ATT&CK","Reference","Key","Name","Data","Key modified UTC","RuleId","Confidence","Enabled","Rule version","Known false positive"};
    static readonly string[] ArtifactCols={"Artifact","Reference","Key","Item","Time","Details","Key modified UTC"};
    static bool ReviewLocation(string value){
        return Regex.IsMatch(value,@"(?i)\\(users|temp|appdata|downloads|public|programdata)\\|%temp%|%appdata%|%localappdata%");
    }
    void Analyze(string[] r,string reference){
        Remember(r,reference);
        string path=r[0].ToLowerInvariant(),name=r[1].ToLowerInvariant(),data=r[3];
        bool review=r[2]!="REG_BINARY" && ReviewLocation(data);
        if(path.Contains(@"\windows defender\")||path.EndsWith(@"\windows defender")){
            if((protections.Contains(name)&&data=="1")||(name=="tamperprotection"&&data=="4"))
                Finding(r,reference,"High","Defender","Protection setting indicates possible disablement. Confirm effective policy.","T1685");
            if(path.Contains(@"\exclusions\")&&r[2]!="KEY"&&!string.IsNullOrWhiteSpace(name)&&!string.IsNullOrWhiteSpace(data)){
                bool temp=Regex.IsMatch(name,@"(?i)(\\(temp|downloads)\\|%temp%\\).+\.(exe|com|dll|cmd|ps1|scr)$");
                Finding(r,reference,temp?"High":"Medium","Defender",temp?"Executable exclusion in Temp or Downloads.":"Review configured exclusion against approved policy.","T1685");
            }
        }
        if(path.Contains(@"\policies\microsoft\windows defender")&&data=="1"&&
            (name=="disablerealtimemonitoring"||name=="disableantispyware"||name=="disableantivirus"))policyRefs.Add(reference);
        if(path.Contains(@"\image file execution options\")&&name=="verifierdlls"&&!string.IsNullOrWhiteSpace(data))
            Finding(r,reference,"High","IFEO","VerifierDlls names a verifier module for this image. Validate the module and its origin.","T1546.012");
        if(path.Contains(@"\silentprocessexit\")&&((name=="monitorprocess"&&!string.IsNullOrWhiteSpace(data))||(name=="reportingmode"&&data!="0"&&data!="")))
            Finding(r,reference,name=="monitorprocess"?"High":"Medium","SilentProcessExit","Exit monitoring configured. Inspect monitor target and authorization.","T1546.012");
        if(path.Contains(@"\image file execution options\")&&name=="debugger"&&!string.IsNullOrWhiteSpace(data))
            Finding(r,reference,"High","IFEO","Debugger redirection configured for an image.","T1546.012");
        if(path.Contains(@"\startupapproved\")&&(path.EndsWith(@"\run")||path.EndsWith(@"\run32")))approvals[ApprovalKey(r[0],name)]=Approval(data);
        if(path.EndsWith(@"\currentversion\run")||path.EndsWith(@"\currentversion\runonce")||path.EndsWith(@"\policies\explorer\run")){
            if(data!=""){
                CommandLead(r,reference,true);
            }
        }
        if(path.EndsWith(@"\winlogon")&&(name=="shell"||name=="userinit")){
            if(!NormalLogin(name,data))
                Finding(r,reference,"High","Winlogon","Shell or Userinit differs from the common Windows default.","T1547.004");
            foreach(string item in data.Split(','))Binary(item,"Winlogon",reference);
        }
        if((path.EndsWith(@"\control\lsa")||path.EndsWith(@"\control\lsa\osconfig")) &&
            (name=="authentication packages"||name=="security packages"||name=="notification packages"))
        {
            string[] packages=data.Trim().TrimEnd('\0').Split(new[]{@"\0"},StringSplitOptions.RemoveEmptyEntries);
            if(packages.Length==0)packages=new[]{""};
            foreach(string item in packages){
                bool known=PackageKnown(name,item,domainController)||Listed("lists/baseline.json",name+":"+item);
                Finding(r,reference,known?"Info":"High","LSA",(known?"Baseline entry: ":"Outside supplied baseline: ")+item,name=="authentication packages"?"T1547.002":name=="notification packages"?"T1556.002":"T1547.005");
            }
        }
        if(path.Contains(@"\services\")&&(name=="imagepath"||name=="servicedll"||name=="failurecommand"))CommandLead(r,reference,false);
        if(path.Contains(@"\schedule\taskcache\tasks\")&&(name=="path"||name=="actions"))TaskRow(r,reference);
        if(name==""&&data.Length>0&&path.Contains(@"\clsid\{")&&path.EndsWith(@"\inprocserver32")){
            var id=path.Split('\\');comPaths[id[id.Length-2]]=data;
        }
        if(path.Contains(@"\clsid\")&&(path.EndsWith(@"\inprocserver32")||path.EndsWith(@"\localserver32"))&&name==""&&data.Trim()!=""&&
          (review||path.StartsWith("hku\\")||path.StartsWith("file |")))ComRow(r,reference);
        if(path.Contains(@"\mountpoints2\")){
            string target=r[0].Substring(path.IndexOf(@"\mountpoints2\")+@"\mountpoints2\".Length).Split('\\')[0].Replace('#','\\');
            Artifact("MountPoints2",r,reference,target,"",r[1]+" "+data);
        }
        if((path.Contains(@"\enum\usb\")||path.Contains(@"\enum\usbstor\"))&&
            new[]{"friendlyname","devicedesc","hardwareid","containerid","mfg","parentidprefix","service"}.Contains(name)){
            string[] nodes=r[0].Split('\\');
            Artifact("USB",r,reference,nodes[nodes.Length-2]+" / "+nodes.Last(),"",r[1]+" "+data);
        }
        if(path.Contains(@"\networklist\")&&new[]{"profilename","description","profileguid","defaultgatewaymac","dnssuffix","category","networkname"}.Contains(name))
            Artifact("NetworkList",r,reference,r[1],"",data);
    }
    void Artifact(string kind,string[] r,string reference,string item,string time,string info){
        Write("Artifacts",ArtifactCols,kind,reference,r[0],item,time,info,r[6]);
    }
    static string Rot(string value){
        return new string(value.Select(c=>c>='a'&&c<='z'?(char)('a'+(c-'a'+13)%26):c>='A'&&c<='Z'?(char)('A'+(c-'A'+13)%26):c).ToArray());
    }
    void DecodeArtifact(string path,string name,byte[] b,int n,string stamp,string reference){
        string p=path.ToLowerInvariant();
        string[] r={path,name,"","","","",stamp};
        if(p.Contains(@"\userassist\")&&p.EndsWith(@"\count")){
            if(n!=16&&n<68){Note(path+" "+name,"ERROR","Unsupported UserAssist size");return;}
            long count=BitConverter.ToUInt32(b,4);
            Artifact("UserAssist",r,reference,Rot(name),Stamp(BitConverter.ToInt64(b,n==16?8:60)),
                "Runs "+(n==16?Math.Max(0,count-5):count)+(n==16?"":" | Focus count "+BitConverter.ToUInt32(b,8)+" | Focus ms "+BitConverter.ToUInt32(b,12)));
        }else if(p.Contains(@"\services\bam\")&&p.Contains(@"\usersettings\")&&n>=8&&name.Contains("\\")){
            Artifact("BAM",r,reference,name,Stamp(BitConverter.ToInt64(b,0)),"Recorded activity UTC");
        }else if(p.Contains(@"\networklist\profiles\")&&name.StartsWith("Date",StringComparison.OrdinalIgnoreCase)&&n==16){
            try{
                var dt=new DateTime(BitConverter.ToUInt16(b,0),BitConverter.ToUInt16(b,2),BitConverter.ToUInt16(b,6),BitConverter.ToUInt16(b,8),BitConverter.ToUInt16(b,10),BitConverter.ToUInt16(b,12),BitConverter.ToUInt16(b,14));
                Artifact("NetworkList",r,reference,name,dt.ToString("yyyy-MM-dd HH:mm:ss.fff"),"Local SYSTEMTIME, offset unknown");
            }catch(ArgumentOutOfRangeException){Note(path,"ERROR","Invalid network profile SYSTEMTIME");}
        }else if(p.Contains(@"\bagmru")&&n>=3){
            if(name.Equals("MRUListEx",StringComparison.OrdinalIgnoreCase)){
                var ids=new List<string>();
                for(int i=0;i+4<=n;i+=4){uint id=BitConverter.ToUInt32(b,i);if(id==uint.MaxValue)break;ids.Add(id.ToString());}
                Artifact("ShellBags",r,reference,name,"","Child order "+string.Join(",",ids));
            }else if(Regex.IsMatch(name,@"^\d+$")){
                int len=BitConverter.ToUInt16(b,0);if(len<3||len>n){Note(path,"ERROR","Invalid shell item length");return;}
                int cls=b[2]&0x70;
                string item="Type 0x"+b[2].ToString("X2");
                if(cls==0x30&&len>14){
                    item=(b[2]&4)!=0?Encoding.Unicode.GetString(b,14,(len-14)&~1):Encoding.Default.GetString(b,14,len-14);
                    item=item.Split('\0')[0];
                }else if(cls==0x20&&len>3)item=Encoding.ASCII.GetString(b,3,len-3).Split('\0')[0];
                else if(b[2]==0x1f&&len>=20)item=new Guid(b.Skip(4).Take(16).ToArray()).ToString();
                Artifact("ShellBags",r,reference,item,"","Child "+name+" | Type 0x"+b[2].ToString("X2"));
            }
        }else if(name.Equals("AppCompatCache",StringComparison.OrdinalIgnoreCase)&&p.Contains(@"\session manager\")){
            int found=0;
            for(int i=0;i+22<=n;i++){
                if(b[i]!=49||b[i+1]!=48||b[i+2]!=116||b[i+3]!=115)continue;
                int size=BitConverter.ToInt32(b,i+8),len=BitConverter.ToUInt16(b,i+12);
                if(len==0||len%2!=0||size<len+10||size>n-i-12)continue;
                Artifact("ShimCache",r,reference,Encoding.Unicode.GetString(b,i+14,len),Stamp(BitConverter.ToInt64(b,i+14+len)),"File modification UTC, not proof of execution");
                found++;i+=11+size;
            }
            if(found==0)Note(path,"ERROR","No supported ShimCache 10ts entries");
        }
    }
}
