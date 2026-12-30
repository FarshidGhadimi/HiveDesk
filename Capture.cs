using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Management;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Collections.Generic;

sealed partial class Capture {
    public static readonly string[] Roots={"HKCR","HKCU","HKLM","HKU","HKCC"};
    public static readonly string[] Reg={"Key","Name","Type","Data","Bytes","Part","Key modified UTC","Details"};
    public static readonly string[] Svc={"Name","DisplayName","State","StartMode","StartName","PathName","ProcessId","ServiceType","Description","ExitCode","DelayedAutoStart","ErrorControl","WMI","SCM","SCM state","SCM display","sc.exe","Registry","Reg type","Reg start","Reg image","Reg account","Reg display","Comparison","Class","ProcessOwner","ServiceDll","FailureCommand","Triggers","SDDL","Key modified UTC","Differences","Resolved display","StartOverride 0","Comparison notes","Display source","Failure actions","Command lookup"};
    static readonly string[] Types={"NONE","SZ","EXPAND_SZ","BINARY","DWORD","DWORD_BIG_ENDIAN","LINK","MULTI_SZ","RESOURCE_LIST","FULL_RESOURCE_DESCRIPTOR","RESOURCE_REQUIREMENTS_LIST","QWORD"};
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern int RegOpenKeyEx(IntPtr key,string sub,uint options,int access,out IntPtr opened);
    [DllImport("advapi32.dll")]
    static extern int RegCloseKey(IntPtr key);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern int RegEnumKeyEx(IntPtr key,int index,StringBuilder name,ref int length,IntPtr reserved,IntPtr cls,IntPtr size,out long time);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern int RegEnumValue(IntPtr key,int index,[Out] char[] name,ref int length,IntPtr reserved,out uint type,[Out] byte[] bytes,ref int count);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern int RegQueryInfoKey(IntPtr key,IntPtr a,IntPtr b,IntPtr c,IntPtr d,IntPtr e,IntPtr f,IntPtr g,IntPtr h,IntPtr i,IntPtr j,out long time);

    readonly char[] valueName=new char[16385];
    byte[] buffer=new byte[4096];
    public volatile bool Cancel;
    public long Rows,Errors,Keys,Values,Denied;
    public volatile string Current="";
    public Action<string[]> Preview {get;set;}

    bool primary=true;
    public long PrimaryRows;
    void Check(){if(Cancel)throw new OperationCanceledException();}
    void Emit(params string[] row){
        Check(); Route(row);
        Interlocked.Increment(ref Rows);
        if(primary && ++PrimaryRows<=2000 && Preview!=null)Preview(row);
    }
    void Issue(string path,string where,int code,string modified=""){
        if(code==5)Denied++;
        Interlocked.Increment(ref Errors);
        Emit(path,"","ERROR","","","",modified,where+" ["+code+"] "+new Win32Exception(code).Message);
    }
    static string Stamp(long ft){
        return ft<=0||ft>2650467743999999999L?"":DateTime.FromFileTimeUtc(ft).ToString("o");
    }
    internal static string Decode(uint t,byte[] b,int n){
        if(t==4 && n==4)return BitConverter.ToUInt32(b,0).ToString();
        if(t==11 && n==8)return BitConverter.ToUInt64(b,0).ToString();
        if(t==5 && n==4)return (((uint)b[0]<<24)|((uint)b[1]<<16)|((uint)b[2]<<8)|b[3]).ToString();
        if((t==1||t==2||t==7||t==6)&&n%2==0){
            string s=Encoding.Unicode.GetString(b,0,n);
            if(s.EndsWith("\0",StringComparison.Ordinal))s=s.Substring(0,s.Length-1);
            if(t==7)return s.Replace("\\","\\\\").Replace("\0","\\0");
            return s;
        }
        return BitConverter.ToString(b,0,n).Replace("-","");
    }
    internal void Record(string path,string name,uint t,byte[] b,int n,string stamp){
        Values++;
        string type=t<Types.Length?"REG_"+Types[t]:"TYPE_"+t;
        string s=Decode(t,b,n);
        if((bothUsers||mergedClasses||configAlias)&&Duplicate(new[]{path,name,type,s,n.ToString(),"1"})){duplicates++;return;}
        int start=0,part=0;
        string reference="";
        do{
            int len=Math.Min(30000,s.Length-start);
            if(len>0 && char.IsHighSurrogate(s[start+len-1]))len--;
            Emit(path,name,type,s.Substring(start,len),n.ToString(),(++part).ToString(),stamp,name==""?"Default value":"");
            if(part==1)reference=lastRef;
            start+=len;
        }while(start<s.Length);
        if(t==3)DecodeArtifact(path,name,b,n,stamp,reference);
    }
    internal void Walk(IntPtr parent,string sub,string path,int depth,long parentTime=0){
        Check();Current=path;
        if(path.Equals(@"HKLM\SAM",StringComparison.OrdinalIgnoreCase)||path.Equals(@"HKLM\SECURITY",StringComparison.OrdinalIgnoreCase)){
            Note(path,"SKIP","Protected store. Metadata only.");return;
        }
        if(path.IndexOf(@"\Services\BTHPORT\Parameters\Keys",StringComparison.OrdinalIgnoreCase)>=0){
            Emit(path,"","KEY","","","",Stamp(parentTime),"Protected pairing store. Parent metadata only.");
            Note(path,"SKIP","Protected Bluetooth pairing store. Parent metadata only.");return;
        }
        if(active!=""&&path.Equals(@"HKLM\SYSTEM\CurrentControlSet",StringComparison.OrdinalIgnoreCase)){
            Note(path,"INFO","Alias of "+active);return;
        }
        if(depth>512){Issue(path,"Depth limit",1001);return;}
        IntPtr key=IntPtr.Zero,childKey=IntPtr.Zero;
        int rc=RegOpenKeyEx(parent,sub,0,9,out key);
        int valueError=rc,childError=rc;
        bool split=rc==5;
        if(split){
            valueError=RegOpenKeyEx(parent,sub,0,1,out key);
            childError=RegOpenKeyEx(parent,sub,0,8,out childKey);
        }else childKey=key;
        string stamp=Stamp(parentTime);
        if(valueError!=0&&childError!=0){
            Issue(path,split?"Values and subkey listing denied. Parent timestamp retained when available":"Open",rc,stamp);
            if(depth==0&&path=="HKCC"&&active!="")Walk(new IntPtr(int.MinValue+2),@"SYSTEM\"+active+@"\Hardware Profiles\Current","HKCC",1);
            return;
        }
        try{
            Keys++;long time;
            if(valueError==0){
                rc=RegQueryInfoKey(key,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out time);
                if(rc!=0)Issue(path,"Metadata",rc,stamp);
                else stamp=Stamp(time);
            }else Issue(path,"Values unavailable. Continuing with permitted subkeys",valueError,stamp);
            if(valueError==0)for(int i=0;;i++){
                Check();
                int length=valueName.Length,n=buffer.Length;
                uint type;
                rc=RegEnumValue(key,i,valueName,ref length,IntPtr.Zero,out type,buffer,ref n);
                if(rc==259){if(i==0)Emit(path,"","KEY","","","",stamp,"No values");break;}
                if(rc==234 && n>buffer.Length){buffer=new byte[n];i--;continue;}
                if(rc!=0){Issue(path,"Values from index "+i,rc);break;}
                Record(path,new string(valueName,0,length),type,buffer,n,stamp);
            }
            if(childError!=0){Issue(path,"Subkeys unavailable. Value read attempted",childError,stamp);return;}
            var child=new StringBuilder(512);
            for(int i=0;;i++){
                Check();int len=child.Capacity;
                rc=RegEnumKeyEx(childKey,i,child,ref len,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out time);
                if(rc==259)break;
                if(rc!=0){Issue(path,"Subkeys from index "+i,rc);break;}
                string name=child.ToString();
                Walk(childKey,name,path+"\\"+name,depth+1,time);
            }
        }finally{if(valueError==0)RegCloseKey(key);if(split&&childError==0)RegCloseKey(childKey);}
    }
}
