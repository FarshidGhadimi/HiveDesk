using System;
using System.IO;
using System.Text;
using System.Runtime.InteropServices;
using System.ComponentModel;
using System.Security.Cryptography.X509Certificates;
using System.Security.AccessControl;
using System.Collections.Generic;
using System.Text.RegularExpressions;

sealed partial class Capture {
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct FileTrust {public uint cb;public string path;public IntPtr handle,subject;}
    [StructLayout(LayoutKind.Sequential)]
    struct Trust {public uint cb;public IntPtr policy,sip;public uint ui,revocation,choice;public IntPtr info;public uint action;public IntPtr state,url;public uint flags,context;}
    [DllImport("wintrust.dll",ExactSpelling=true)]
    static extern uint WinVerifyTrust(IntPtr window,ref Guid action,ref Trust data);
    internal static string Verify(string file){
        var id=new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        var fi=new FileTrust{cb=(uint)Marshal.SizeOf(typeof(FileTrust)),path=file};
        IntPtr ptr=Marshal.AllocHGlobal((int)fi.cb);
        try{
            Marshal.StructureToPtr(fi,ptr,false);
            var t=new Trust{cb=(uint)Marshal.SizeOf(typeof(Trust)),ui=2,choice=1,info=ptr,flags=0x1010};
            uint code=WinVerifyTrust(new IntPtr(-1),ref id,ref t);
            return code==0?"Trusted":code==0x800B0100?"No embedded signature":"Trust result 0x"+code.ToString("X8");
        }finally{Marshal.DestroyStructure(ptr,typeof(FileTrust));Marshal.FreeHGlobal(ptr);}
    }
    static string Expand(string path){
        string v=Environment.ExpandEnvironmentVariables((path??"").Trim());
        string win=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if(v.StartsWith(@"\??\"))v=v.Substring(4);
        if(v.StartsWith(@"\SystemRoot\",StringComparison.OrdinalIgnoreCase))v=win+v.Substring(11);
        if(v.StartsWith(@"System32\",StringComparison.OrdinalIgnoreCase)||v.StartsWith(@"SysWOW64\",StringComparison.OrdinalIgnoreCase))v=Path.Combine(win,v);
        return v;
    }
    internal static string Resolve(string command){
        string p=Expand(command);
        if(p.StartsWith("\"")){
            int at=p.IndexOf('"',1);if(at<1)return "";
            p=p.Substring(1,at-1);
        }else{
            var match=Regex.Match(p,@"^.*?\.(exe|com|dll|sys|ocx|scr|bat|cmd|ps1|vbs)(?=$|[\s,])",RegexOptions.IgnoreCase);
            if(match.Success)p=match.Value;
            else p=p.Split(' ')[0];
        }
        p=Expand(p);
        if(p.Equals("explorer.exe",StringComparison.OrdinalIgnoreCase))p=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"explorer.exe");
        if(!p.Contains("\\")&&!p.Contains("/")&&p!="")p=Path.Combine(Environment.SystemDirectory,p);
        if(!Regex.IsMatch(p,@"^[A-Za-z]:[\\/]")||p.Substring(2).Contains(":"))return "";
        p=Path.GetFullPath(p);
        if(new DriveInfo(Path.GetPathRoot(p)).DriveType!=DriveType.Fixed)return "";
        for(var dir=new FileInfo(p).Directory;dir!=null;dir=dir.Parent){
            if(!dir.Exists)throw new DirectoryNotFoundException(dir.FullName);
            if((dir.Attributes&FileAttributes.ReparsePoint)!=0)return "";
        }
        if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)return "";
        return p;
    }
    readonly Dictionary<string,string[]> binaryCache=new Dictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    static readonly string[] binCols={"Reference","Role","Command","File","SHA256","Authenticode","Signer","Created UTC","Modified UTC","Accessed UTC","Bytes","Status"};
    string[] Binary(string command,string role,string reference){
        if(string.IsNullOrWhiteSpace(command)||command.Trim().Equals("not used",StringComparison.OrdinalIgnoreCase))return new string[12];
        if(Replay){string[] prior;return recorded.TryGetValue(command,out prior)?prior:new string[12];}
        Check();
        string[] data=new string[binCols.Length];data[0]=reference;data[1]=role;data[2]=command;
        try{
            string path=Resolve(command);
            if(path=="")throw new IOException("Unresolved, remote or linked file");
            data[3]=path;
            string[] old;
            if(binaryCache.TryGetValue(path,out old))Array.Copy(old,4,data,4,data.Length-4);
            else{
                var f=new FileInfo(path);
                data[7]=f.CreationTimeUtc.ToString("o");data[8]=f.LastWriteTimeUtc.ToString("o");
                data[9]=f.LastAccessTimeUtc.ToString("o");data[10]=f.Length.ToString();
                data[4]=Hash(path);data[5]=Verify(path);
                string catalog=null;
                if(data[5]=="No embedded signature"){
                    try{catalog=CatalogPath(path);if(catalog!=null)data[5]="Trusted (catalog)";}
                    catch(Exception ex){Note(path,"PARTIAL","Catalog lookup: "+ex.Message);}
                }
                try{using(var signer=new X509Certificate2(X509Certificate.CreateFromSignedFile(catalog??path)))data[6]=signer.Subject;}
                catch(System.Security.Cryptography.CryptographicException){}
                f.Refresh();
                if(data[8]!=f.LastWriteTimeUtc.ToString("o")||data[10]!=f.Length.ToString())throw new IOException("File changed during inspection");
                data[11]="Read";binaryCache.Add(path,data);
            }
        }catch(Exception e){data[11]=(e is FileNotFoundException||e is DirectoryNotFoundException?"Missing: ":"")+e.Message;Note(role+" | "+command,"ERROR",e.Message);}
        Indicators(data);Write("Binaries",binCols,data);return data;
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr OpenSCManager(string host,string db,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr OpenService(IntPtr scm,string name,uint access);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool QueryServiceObjectSecurity(IntPtr handle,uint mask,byte[] buffer,int size,out int need);
    [DllImport("advapi32.dll")]static extern bool CloseServiceHandle(IntPtr handle);
    static string Sddl(string name){
        var scm=OpenSCManager(null,null,1);if(scm==IntPtr.Zero)throw new Win32Exception();
        try{
            var h=OpenService(scm,name,0x20000);if(h==IntPtr.Zero)throw new Win32Exception();
            try{
                byte[] b=new byte[8192];int needed;
                if(!QueryServiceObjectSecurity(h,7,b,b.Length,out needed))throw new Win32Exception();
                return new RawSecurityDescriptor(b,0).GetSddlForm(AccessControlSections.Access|AccessControlSections.Owner|AccessControlSections.Group);
            }finally{CloseServiceHandle(h);}
        }finally{CloseServiceHandle(scm);}
    }
}
