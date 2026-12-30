using System;
using System.IO;
using System.Text;
using System.Collections.Generic;

// Bounded, read-only REGF base-file reader for unloaded profile hives.
// Never mounts an input or replays transaction logs.
sealed partial class Capture {
    sealed class HiveException:Exception{public HiveException(string message):base(message){}}
    sealed class HiveReader {
        readonly Capture capture;
        readonly Stream input;
        readonly HashSet<uint> visited=new HashSet<uint>();
        long end,budget;
        static readonly Encoding Latin=Encoding.GetEncoding(28591);
        public HiveReader(Capture job,Stream stream){capture=job;input=stream;end=stream.Length;budget=end*16;}
        static void Require(bool ok){if(!ok)throw new HiveException("Invalid or unsupported hive structure");}
        static int U16(byte[] b,int at){return BitConverter.ToUInt16(b,at);}
        static uint U32(byte[] b,int at){return BitConverter.ToUInt32(b,at);}
        static string Tag(byte[] b){return Encoding.ASCII.GetString(b,0,2);}
        byte[] Bytes(long pos,int size){
            capture.Check();
            Require(size>=0 && size<=33554432 && pos>=0 && pos+size<=end && (budget-=size)>=0);
            byte[] b=new byte[size];
            try{
                input.Position=pos;
                for(int offset=0;offset<size;){
                    int n=input.Read(b,offset,size-offset);Require(n>0);offset+=n;
                }
            }catch(IOException e){throw new HiveException(e.Message);}
            return b;
        }
        byte[] Cell(uint index,int min,int take=-1){
            long pos=4096L+index;
            Require(index%8==0);
            long length=-(long)BitConverter.ToInt32(Bytes(pos,4),0);
            Require(length>=4L+min && length%8==0 && pos+length<=end);
            return Bytes(pos+4,take<0?(int)(length-4):take);
        }
        static string Name(byte[] b,int at,int len,bool compressed){
            Require(at+len<=b.Length);
            return (compressed?Latin:Encoding.Unicode).GetString(b,at,len);
        }
        public void Read(string file){
            var header=Bytes(0,512);
            Require(Encoding.ASCII.GetString(header,0,4)=="regf" && U32(header,20)==1);
            Require(U32(header,4)==U32(header,8));
            uint check=0;
            for(int i=0;i<508;i+=4)check^=U32(header,i);
            if(check==0)check=1;else if(check==uint.MaxValue)check--;
            Require(check==U32(header,508));
            end=4096L+U32(header,40);Require(end<=input.Length);
            Key(U32(header,36),"FILE | "+file,0);
        }
        IEnumerable<uint> Children(uint index,int level){
            Require(level<16 && visited.Add(index));
            var list=Cell(index,4);
            string tag=Tag(list);
            Require(tag=="ri"||tag=="li"||tag=="lh"||tag=="lf");
            int count=U16(list,2),step=tag=="lf"||tag=="lh"?8:4;
            Require(4+step*count<=list.Length);
            for(int i=0;i<count;i++){
                uint child=U32(list,4+i*step);
                if(tag=="ri"){foreach(uint id in Children(child,level+1))yield return id;}
                else yield return child;
            }
        }
        byte[] Data(byte[] vk){
            uint size=U32(vk,4);
            int n=(int)(size&0x7fffffff);
            Require(n<=33554432);
            if(n==0)return new byte[0];
            if((size&0x80000000)!=0){
                Require(n<=4);var small=new byte[n];Array.Copy(vk,8,small,0,n);return small;
            }
            uint id=U32(vk,8);
            if(n<=16344)return Cell(id,n,n);
            var db=Cell(id,8);
            if(db.Length>=n){Array.Resize(ref db,n);return db;}
            Require(Tag(db)=="db");
            int count=U16(db,2);
            Require(count==(n+16343)/16344);
            var offsets=Cell(U32(db,4),4*count);
            var result=new byte[n];
            for(int i=0;i<count;i++){
                int length=Math.Min(16344,n-i*16344);
                Array.Copy(Cell(U32(offsets,i*4),length,length),0,result,i*16344,length);
            }
            return result;
        }
        void Key(uint index,string parent,int depth){
            Require(depth<=512 && visited.Add(index));
            var nk=Cell(index,76);
            Require(Tag(nk)=="nk");
            string path=parent+"\\"+Name(nk,76,U16(nk,72),(U16(nk,2)&32)!=0);
            Require(path.Length<=32000);
            capture.Current=path;capture.Keys++;
            string stamp=Stamp(BitConverter.ToInt64(nk,4));
            uint count=U32(nk,36);
            Require(count<=1000000);
            if(count==0)capture.Emit(path,"","KEY","","","",stamp,"No values");
            else{
                var ids=Cell(U32(nk,40),4*(int)count);
                for(int i=0;i<count;i++){
                    var vk=Cell(U32(ids,4*i),20);
                    Require(Tag(vk)=="vk");
                    string name=Name(vk,20,U16(vk,2),(U16(vk,16)&1)!=0);
                    var data=Data(vk);
                    capture.Record(path,name,U32(vk,12),data,data.Length,stamp);
                }
            }
            uint expected=U32(nk,20),seen=0;
            if(expected>0)foreach(uint id in Children(U32(nk,28),0)){
                Require(++seen<=expected);Key(id,path,depth+1);
            }
            Require(expected==seen);
        }
    }
}
