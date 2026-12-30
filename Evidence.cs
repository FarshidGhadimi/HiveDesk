using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;

sealed partial class Capture {
    internal void CopyFiles(string amcache){
        var bases=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var r in files.Values){
            string name=Path.GetFileName(r[0]).ToUpperInvariant();
            if(r[1]=="Profile"||r[0]==amcache||new[]{"SOFTWARE","DEFAULT","COMPONENTS","DRIVERS"}.Contains(name))bases.Add(r[0]);
        }
        Phase="Copying evidence";int index=0;
        foreach(string file in bases){
            Check();string folder=Path.GetDirectoryName(file),name=Path.GetFileName(file);
            string prefix="Evidence-"+(++index).ToString("D5")+"-";
            CopyOne(file,prefix+name);
            Probe(folder,delegate{
                foreach(var path in Directory.EnumerateFiles(folder,name+".*")){
                    string tail=path.Substring(file.Length).ToLowerInvariant();
                    if(tail==".log"||tail==".log1"||tail==".log2"||tail.EndsWith(".regtrans-ms")||tail.EndsWith(".blf"))
                        CopyOne(path,prefix+Path.GetFileName(path));
                }
            });
        }
    }
    void CopyOne(string path,string dest){
        Check();Current=path;
        string target=Path.Combine(directory,dest);
        string status="Copied",hash="",time="",mode="Live";
        try{
            var info=new FileInfo(path);
            if((info.Attributes&FileAttributes.ReparsePoint)!=0)throw new IOException("Link skipped");
            for(var parent=info.Directory;parent!=null;parent=parent.Parent)
                if((parent.Attributes&FileAttributes.ReparsePoint)!=0)throw new IOException("Linked directory skipped");
            FileStream source=null;
            if(snapshotDevice!=null&&Eligible(path)){
                try{source=ReadSnapshot(path);mode="VSS "+snapshotId;}
                catch(Exception e){Note(path,"ERROR","VSS read: "+e.Message+". Trying live file.");}
            }
            long len;
            using(var src=source??new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
            using(var output=new FileStream(target,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                len=src.Length;long ft;
                if(!GetFileTime(src.SafeFileHandle,IntPtr.Zero,IntPtr.Zero,out ft))throw new System.ComponentModel.Win32Exception();
                time=Stamp(ft);
                var block=new byte[131072];int n;
                while((n=src.Read(block,0,block.Length))>0){Check();output.Write(block,0,n);}
            }
            if(new FileInfo(target).Length!=len)throw new IOException("Incomplete copy");
            hash=Hash(target);info.Refresh();
            if(mode=="Live"&&(len!=info.Length||time!=info.LastWriteTimeUtc.ToString("o")))throw new IOException("Source changed during copy");
        }catch(OperationCanceledException){throw;}
        catch(Exception ex){
            if(File.Exists(target))File.Delete(target);
            dest="";hash="";status=ex.Message;Note(path,"ERROR","Copy: "+status);
        }
        if(dest!="")summaries.Add(new[]{"Evidence / "+dest,path+" | "+mode+" | SHA-256 "+hash});
        Write("Acquisition",new[]{"Source","Copy","SHA256","Source modified UTC","Status","Method"},path,dest,hash,time,status,mode);
    }
}
