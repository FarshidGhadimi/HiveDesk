using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

sealed partial class Capture {
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct CatFile { public uint Size;[MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)]public string Path; }
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct Member {
        public uint Size,Version;
        public string Catalog,Tag,Path;
        public IntPtr Handle,Hash;
        public uint Length;
        public IntPtr Context,Admin;
    }
    [DllImport("wintrust.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern bool CryptCATAdminAcquireContext2(out IntPtr admin,ref Guid subsystem,string algorithm,IntPtr policy,uint flags);
    [DllImport("wintrust.dll")]static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin,IntPtr file,ref uint length,byte[] hash,uint flags);
    [DllImport("wintrust.dll")]static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin,byte[] hash,uint length,uint flags,ref IntPtr previous);
    [DllImport("wintrust.dll")]static extern bool CryptCATCatalogInfoFromContext(IntPtr cat,ref CatFile info,uint flags);
    [DllImport("wintrust.dll")]static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin,IntPtr cat,uint flags);
    [DllImport("wintrust.dll")]static extern bool CryptCATAdminReleaseContext(IntPtr admin,uint flags);
    internal static bool Trusted(string status){return status=="Trusted"||status=="Trusted (catalog)";}
    internal static string CatalogPath(string file){
        var subsystem=new Guid("F750E6C3-38EE-11D1-85E5-00C04FC295EE");
        using(var stream=File.Open(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)){
            foreach(string algo in new[]{"SHA256","SHA1"}){
                IntPtr admin,cat=IntPtr.Zero;
                if(!CryptCATAdminAcquireContext2(out admin,ref subsystem,algo,IntPtr.Zero,0))continue;
                try{
                    stream.Position=0;
                    var h=stream.SafeFileHandle.DangerousGetHandle();
                    uint n=0;CryptCATAdminCalcHashFromFileHandle2(admin,h,ref n,null,0);
                    if(n==0||n>128)continue;
                    byte[] digest=new byte[n];
                    if(!CryptCATAdminCalcHashFromFileHandle2(admin,h,ref n,digest,0))continue;
                    for(int i=0;i<64;i++){
                        cat=CryptCATAdminEnumCatalogFromHash(admin,digest,n,0,ref cat);
                        if(cat==IntPtr.Zero)break;
                        var info=new CatFile{Size=(uint)Marshal.SizeOf(typeof(CatFile))};
                        if(!CryptCATCatalogInfoFromContext(cat,ref info,0))continue;
                        var pinned=GCHandle.Alloc(digest,GCHandleType.Pinned);
                        var m=new Member{Size=(uint)Marshal.SizeOf(typeof(Member)),Catalog=info.Path,Tag=BitConverter.ToString(digest).Replace("-",""),Path=file,Handle=h,Hash=pinned.AddrOfPinnedObject(),Length=n,Admin=admin};
                        IntPtr p=Marshal.AllocHGlobal((int)m.Size);
                        try{
                            Marshal.StructureToPtr(m,p,false);
                            var id=new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                            var t=new Trust{cb=(uint)Marshal.SizeOf(typeof(Trust)),ui=2,choice=2,info=p,flags=0x1010};
                            if(WinVerifyTrust(new IntPtr(-1),ref id,ref t)==0)return info.Path;
                        }finally{Marshal.DestroyStructure(p,typeof(Member));Marshal.FreeHGlobal(p);pinned.Free();}
                    }
                }finally{
                    if(cat!=IntPtr.Zero)CryptCATAdminReleaseCatalogContext(admin,cat,0);
                    CryptCATAdminReleaseContext(admin,0);
                }
            }
        }
        return null;
    }
}
