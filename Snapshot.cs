using System;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.ComponentModel;
using Microsoft.Win32.SafeHandles;

sealed partial class Capture {
    public bool UseSnapshot;
    ManagementObject ownedSnapshot;
    string snapshotDevice,snapshotId;
    readonly string volume=Path.GetPathRoot(Environment.SystemDirectory);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFile(string path,uint access,uint sharing,IntPtr security,uint disposition,uint flags,IntPtr template);
    void BeginSnapshot(){
        if(!UseSnapshot)return;
        Phase="Creating VSS snapshot";
        Probe("VSS "+volume,delegate{
            using(var provider=new ManagementClass("Win32_ShadowCopy"))
            using(var args=provider.GetMethodParameters("Create")){
                args["Volume"]=volume;args["Context"]="ClientAccessible";
                using(var result=provider.InvokeMethod("Create",args,null)){
                    int rc=Convert.ToInt32(result["ReturnValue"]);
                    if(rc!=0)throw new IOException("VSS Create returned "+rc+". Live file reads will be attempted.");
                    snapshotId=Guid.Parse((string)result["ShadowID"]).ToString("B");
                }
            }
            ownedSnapshot=new ManagementObject("Win32_ShadowCopy.ID=\""+snapshotId+"\"");
            ownedSnapshot.Get();
            if(new Guid((string)ownedSnapshot["ID"])!=new Guid(snapshotId))throw new IOException("Unexpected snapshot identity");
            string device=(string)ownedSnapshot["DeviceObject"];
            if(!System.Text.RegularExpressions.Regex.IsMatch(device,@"^\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy[0-9]+$",System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                throw new IOException("Unexpected VSS device");
            snapshotDevice=device;
            summaries.Add(new[]{"VSS acquisition",snapshotId+" on "+volume});
        });
        Phase="Copying evidence";
    }
    void EndSnapshot(){
        if(ownedSnapshot==null)return;
        try{
            ownedSnapshot.Get();
            if(new Guid((string)ownedSnapshot["ID"])!=new Guid(snapshotId))throw new IOException("Unexpected snapshot identity");
            ownedSnapshot.Delete();
            Note("VSS "+snapshotId,"OK","Temporary case snapshot released");
        }catch(Exception e){Note("VSS "+snapshotId,"ERROR","Could not confirm snapshot release: "+e.Message);}
        finally{ownedSnapshot.Dispose();ownedSnapshot=null;snapshotDevice=null;}
    }
    internal bool Eligible(string path){
        string full=Path.GetFullPath(path);
        if(!full.StartsWith(volume,StringComparison.OrdinalIgnoreCase)||full.Substring(volume.Length).Contains(":"))return false;
        string folder=Path.GetDirectoryName(full),name=Path.GetFileName(full).ToUpperInvariant();
        foreach(string ext in new[]{".LOG",".LOG1",".LOG2"})if(name.EndsWith(ext))name=name.Substring(0,name.Length-ext.Length);
        if(folder.Equals(Path.Combine(Environment.SystemDirectory,"config"),StringComparison.OrdinalIgnoreCase))
            return name=="DEFAULT"||name=="SOFTWARE";
        if(folder.Equals(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),@"appcompat\Programs"),StringComparison.OrdinalIgnoreCase))return name=="AMCACHE.HVE";
        string users=Path.Combine(volume,"Users")+"\\";
        if(!folder.StartsWith(users,StringComparison.OrdinalIgnoreCase))return false;
        var parts=folder.Substring(users.Length).Split('\\');
        return (name=="NTUSER.DAT"&&parts.Length==1)||(name=="USRCLASS.DAT"&&parts.Length==5&&
            string.Join("\\",parts.Skip(1)).Equals(@"AppData\Local\Microsoft\Windows",StringComparison.OrdinalIgnoreCase));
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileTime(SafeFileHandle h,IntPtr created,IntPtr accessed,out long modified);
    FileStream ReadSnapshot(string path){
        if(!Eligible(path)||snapshotDevice==null)throw new IOException("File outside VSS scope");
        string source=snapshotDevice+"\\"+Path.GetFullPath(path).Substring(volume.Length);
        var h=CreateFile(source,0x80000000,7,IntPtr.Zero,3,0x00200000,IntPtr.Zero);
        if(h.IsInvalid){int err=Marshal.GetLastWin32Error();h.Dispose();throw new Win32Exception(err);}
        try{return new FileStream(h,FileAccess.Read,131072,false);}
        catch{h.Dispose();throw;}
    }
}
