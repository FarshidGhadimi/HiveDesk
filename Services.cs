using System;
using System.IO;
using System.Management;
using System.ServiceProcess;
using System.Diagnostics;
using System.Text;
using System.Globalization;
using System.Collections.Generic;
using Microsoft.Win32;

sealed partial class Capture {
    const string ServiceKey=@"SYSTEM\CurrentControlSet\Services";
    readonly SortedDictionary<string,string[]> services=new SortedDictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    readonly List<string[]> notes=new List<string[]>();
    readonly List<string[]> raw=new List<string[]>();
    string[] Service(string name){
        string[] fields;
        if(!services.TryGetValue(name,out fields)){
            fields=new string[Svc.Length];fields[0]=name;
            services.Add(name,fields);
        }
        return fields;
    }
    void Note(string source,string result,string detail){
        if(result=="ERROR")Errors++;
        if(result=="ERROR"||result=="SKIP"||result=="PARTIAL")Problems.Add(new[]{source,detail,result,"Sources.jsonl#"+(notes.Count+1)});
        notes.Add(new[]{source,result,detail});
    }
    void Probe(string source,Action action){
        Check();Current=source;
        try{action();}
        catch(OperationCanceledException){throw;}
        catch(Exception ex){Note(source,"ERROR",ex.GetType().Name+" [0x"+ex.HResult.ToString("X8")+"] "+ex.Message);}
    }
    void Wmi(string source){
        int count=0;
        using(var query=new ManagementObjectSearcher("SELECT * FROM "+source))
        using(var results=query.Get()){
            foreach(ManagementObject service in results)using(service){
                Check();
                var fields=Service((string)service["Name"]);
                fields[12]="Yes";if(source=="Win32_SystemDriver")fields[24]="Driver";count++;
                foreach(PropertyData p in service.Properties){
                    int i=Array.IndexOf(Svc,p.Name,0,12);
                    if(i>0)fields[i]=Convert.ToString(p.Value,CultureInfo.InvariantCulture);
                }
            }
        }
        Note(source,count==0?"ERROR":"OK",count+" services");
    }
    void Manager(bool driver){
        var list=driver?ServiceController.GetDevices():ServiceController.GetServices();
        try{
            foreach(var item in list){
                Check();
                var fields=Service(item.ServiceName);fields[13]="Yes";if(driver)fields[24]="Driver";
                fields[14]=item.Status.ToString();fields[15]=item.DisplayName;
            }
        }finally{foreach(var item in list)item.Dispose();}
        Note(driver?"SCM drivers":"SCM (services.msc)",list.Length==0?"ERROR":"OK",list.Length+" services");
    }
    void RegistryNames(){
        using(var root=Registry.LocalMachine.OpenSubKey(ServiceKey)){
            if(root==null)throw new IOException("Services key not found");
            var list=root.GetSubKeyNames();
            foreach(string name in list){
                Check();var fields=Service(name);fields[17]="Yes";
                Probe(@"HKLM\"+ServiceKey+"\\"+name,delegate{
                    using(var k=root.OpenSubKey(name)){
                        if(k==null)throw new IOException("Key unavailable");
                        int i=18;
                        foreach(var column in new[]{"Type","Start","ImagePath","ObjectName","DisplayName"}){
                            object value=k.GetValue(column,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
                            fields[i++]=value is byte[]?BitConverter.ToString((byte[])value):value is string[]?string.Join(" | ",(string[])value):Convert.ToString(value);
                        }
                        Probe("Display / "+name,()=>ReadDisplay(k,fields));
                        Probe("Start override / "+name,delegate{
                            using(var ov=k.OpenSubKey("StartOverride"))if(ov!=null)fields[33]=Convert.ToString(ov.GetValue("0"));
                        });
                        Details(k,fields);
                    }
                });
            }
            Note(ServiceKey,list.Length==0?"ERROR":"OK",list.Length+" subkeys including drivers");
        }
    }
    void Sc(){
        const string args="query type= service state= all bufsize= 262144";
        var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"sc.exe"),args){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,
            StandardOutputEncoding=Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage)};
        using(var p=Process.Start(info)){
            var output=p.StandardOutput.ReadToEndAsync();
            var error=p.StandardError.ReadToEndAsync();
            var watch=Stopwatch.StartNew();
            while(!p.WaitForExit(150)){
                if(Cancel||watch.Elapsed.TotalSeconds>60){
                    try{p.Kill();}catch(InvalidOperationException){}
                    Check();throw new System.TimeoutException("sc.exe timed out");
                }
            }
            int count=0;
            foreach(string stream in new[]{"stdout","stderr"}){
                using(var reader=new StringReader(stream=="stdout"?output.Result:error.Result)){
                    string line;
                    while((line=reader.ReadLine())!=null){
                        Check();raw.Add(new[]{stream,(raw.Count+1).ToString(),line});
                        if(stream=="stdout" && line.StartsWith("SERVICE_NAME:",StringComparison.OrdinalIgnoreCase)){
                            Service(line.Substring(13).Trim())[16]="Yes";count++;
                        }
                    }
                }
            }
            Note("sc.exe "+args,p.ExitCode==0&&count>0?"OK":"ERROR","Exit "+p.ExitCode+", "+count+" recognized names. See SC output.");
        }
    }
    void Services(){
        Phase="Collecting service sources";Probe("SCM",()=>Manager(false));Probe("SCM drivers",()=>Manager(true));Probe("Win32_Service",()=>Wmi("Win32_Service"));Probe("Win32_SystemDriver",()=>Wmi("Win32_SystemDriver"));Probe("Process owners",Owners);Probe("sc.exe",Sc);Probe(ServiceKey,RegistryNames);
        Phase="Checking service binaries";int delta=0;
        foreach(var f in services.Values){
            Check();Current=f[0];
            if(f[24]!="Driver"&&f[13]!=f[16])delta++;
            int before=serviceSummary.Count;
            Probe("Service / "+f[0],()=>FinishService(f));
            if(serviceSummary.Count==before){
                var fallback=new string[SummaryCols.Length];fallback[0]=f[0];fallback[1]=f[24];fallback[2]=f[2]??f[14];
                fallback[3]=f[4]??f[21];fallback[4]=f[25];fallback[5]=f[6];fallback[6]=f[3]??f[19];fallback[7]="Partial";
                fallback[15]=f[1]??f[15]??f[22];serviceSummary.Add(fallback);
            }
        }
        if(delta>0)Note("SCM vs sc.exe","ERROR",delta+" names differ. Check localization, buffer and live changes.");
        Phase="Reading service registry";primary=false;
        foreach(var line in raw)Write("SC-output",new[]{"Stream","Line","Text"},line);
        Walk(new IntPtr(int.MinValue+2),ServiceKey,@"HKLM\"+ServiceKey,0);
    }
}

