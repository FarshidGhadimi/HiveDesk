using System;
using System.IO;
using System.Linq;
using System.Text;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using System.Collections.Generic;
using Microsoft.Win32;

sealed partial class Capture {
    internal bool Replay=false;
    string defenderState="",defenderServiceRef="";
    readonly List<string> policyRefs=new List<string>();
    readonly Dictionary<string,List<string>> comRefs=new Dictionary<string,List<string>>(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string,string[]> comRows=new Dictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string,string[]> tasks=new Dictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string,string> comPaths=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
    internal static readonly string[] SummaryCols={"Name","Class","State","Configured account","Process owner","PID","Startup","Comparison","Differences","Key modified UTC","Reference","SHA-256","Authenticode","Signer","Comparison notes","Display name","Display source","Failure actions","Command lookup"};
    internal static readonly string[] GapCols={"Source / path","Reason","Status","Reference"};
    internal List<string[]> Findings {get{return findings;}}
    internal List<string[]> Summary {get{return summaries;}}
    internal List<string[]> ServiceRows {get{return serviceSummary;}}
    void Context(){
        if(defenderServiceRef=="")Probe("WinDefend status",delegate{
            using(var service=new ServiceController("WinDefend")){
                defenderState=service.Status.ToString();
                defenderServiceRef=Write("Defender-context",new[]{"Source","Name","Data"},"SCM","WinDefend",defenderState);
            }
        });
        if(policyRefs.Count==0)foreach(string path in new[]{@"SOFTWARE\Policies\Microsoft\Windows Defender",@"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"}){
            Probe(path,delegate{
                using(var k=Registry.LocalMachine.OpenSubKey(path)){
                    if(k==null)return;
                    foreach(var name in new[]{"DisableAntiSpyware","DisableAntiVirus","DisableRealtimeMonitoring"}){
                        if(Convert.ToString(k.GetValue(name))=="1")policyRefs.Add(Write("Defender-context",new[]{"Source","Name","Data"},"HKLM\\"+path,name,"1"));
                    }
                }
            });
        }
    }
    void ComRow(string[] r,string reference){
        string key=r[3].Trim().Trim('"');
        List<string> group;
        if(!comRefs.TryGetValue(key,out group)){
            comRows[key]=r;comRefs[key]=group=new List<string>();
        }
        group.Add(reference);
    }
    void TaskRow(string[] r,string reference){
        string[] task;
        if(!tasks.TryGetValue(r[0],out task))tasks[r[0]]=task=new[]{r[0],"","",""};
        if(r[1].Equals("Path",StringComparison.OrdinalIgnoreCase))task[1]=r[3];
        else {task[2]=r[3];task[3]=reference;}
    }
    static string ReadField(BinaryReader reader){
        int n=reader.ReadInt32();
        if(n<0||n%2!=0||n>reader.BaseStream.Length-reader.BaseStream.Position)throw new InvalidDataException("Invalid action string");
        return Encoding.Unicode.GetString(reader.ReadBytes(n)).TrimEnd('\0');
    }
    void TaskActions(string[] task){
        string hex=task[2];
        if(hex.Length==0||hex.Length%2!=0)throw new InvalidDataException("Missing or incomplete Actions");
        var data=new byte[hex.Length/2];
        for(int i=0;i<data.Length;i++)data[i]=Convert.ToByte(hex.Substring(i*2,2),16);
        using(var reader=new BinaryReader(new MemoryStream(data))){
            int version=reader.ReadUInt16();
            if(version!=2&&version!=3)throw new InvalidDataException("Unsupported action version "+version);
            ReadField(reader);
            while(reader.BaseStream.Position<data.Length){
                int kind=reader.ReadUInt16();ReadField(reader);
                string target="",args="",type="";
                if(kind==0x6666){
                    target=ReadField(reader);args=ReadField(reader);ReadField(reader);
                    if(version==3)reader.ReadUInt16();
                    type="Exec";
                }else if(kind==0x7777){
                    string guid=new Guid(reader.ReadBytes(16)).ToString("B");
                    args=ReadField(reader);type="COM "+guid;
                    if(!comPaths.TryGetValue(guid,out target))target="";
                }else throw new InvalidDataException("Unrecognized task action "+kind);
                var info=Binary(target,"Task",task[3]);
                if(!Replay)Write("Task-actions",new[]{"Reference","Task","Type","Target","Arguments","Trust"},task[3],task[1],type,target,args,info[5]);
                SignatureLead(target,info,task[3]);
                bool suspicious=Regex.IsMatch(args,@"(?i)(https?://|-(enc|encodedcommand)\b|\\(temp|downloads|public)\\)")||
                    Regex.IsMatch(target,@"(?i)(^|\\)(mshta|wscript|cscript|powershell|pwsh)(\.exe)?$");
                bool untrusted=!Trusted(info[5])&&(ReviewLocation(target)||(!Replay&&target!=""&&info[11]!="Read"));
                if(suspicious||untrusted){
                    string[] row={task[0],task[1],"",type+" "+target+" "+args};
                    Finding(row,task[3],"Medium","TaskCache",suspicious?"Review interpreter or external action arguments.":"Action references an unusual or unavailable target without confirmed trust.","T1053.005");
                }
            }
        }
    }
    internal void FinishAnalysis(bool live){
        if(live)Context();
        if(defenderServiceRef!="")checkedFamilies.Add("Defender");
        if(string.Equals(defenderState,"Stopped",StringComparison.OrdinalIgnoreCase)){
            bool both=policyRefs.Count>0;
            Finding(new[]{"SCM\\WinDefend","State","","Stopped"},defenderServiceRef+(both?" | "+string.Join(" | ",policyRefs):""),
                both?"Critical":"Medium","Defender",both?"WinDefend stopped and disable policy values observed. Verify effective policy and other security providers.":"WinDefend was stopped. Verify intended endpoint protection.","T1685");
        }
        foreach(var pair in comRefs){
            Check();string[] r=comRows[pair.Key];var refs=pair.Value;
            var bin=Binary(r[3],"COM group",refs[0]);
            bool trusted=Trusted(bin[5])&&bin[11]=="Read";
            if(!Replay)foreach(string item in refs)Write("COM-members",new[]{"Group","Reference","Target","Trust"},refs[0],item,pair.Key,bin[5]);
            Finding(r,refs[0],trusted?"Info":ReviewLocation(r[3])?"Medium":"Low","COM",
                refs.Count+" registrations for this target. "+(trusted?"Trusted signature.":Replay?"Historical signature unavailable.":"Trust unconfirmed. See COM-members."),"T1546.015");
        }
        Correlate();
        foreach(var t in tasks.Values){
            Check();
            try{TaskActions(t);}
            catch(Exception e){
                if(!(e is InvalidDataException||e is FormatException||e is EndOfStreamException||e is ArgumentException))throw;
                Note(t[0],"ERROR","Action parse: "+e.Message);
            }
        }
    }
}
