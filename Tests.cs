using System;
using System.Linq;
using System.IO;
using System.IO.Compression;
using System.Xml.Linq;
using System.Text;
sealed partial class Capture{
 static void Require(bool ok,string msg){if(!ok)throw new Exception(msg);}
 public static void CheckReports(){
  foreach(string m in new[]{"Registry","Services","ScheduledTasks","InstalledApps","Startup"}){
   string dir=Path.Combine(Path.GetTempPath(),"Test-"+Guid.NewGuid().ToString("N"));
   try{
    var c=new Capture{Mode=m};
    c.Save(dir,m=="Services"?null:m=="Registry"?new[]{"HKCU","HKU","HKLM","HKCR"}:new string[0],x=>{
     x.Note("C:\\Missing","ERROR","File missing");x.Note("Test","SKIP","Skipped link");x.Note("File","PARTIAL","Some data unavailable");
     if(m=="Registry"){
      x.Issue("HKLM\\Denied","Opening",5);
      var bytes=Encoding.Unicode.GetBytes(new string('z',60100));
      x.Record("HKU\\"+x.sid+"\\Item","Demo",1,bytes,bytes.Length,"");
      foreach(string k in new[]{@"HKLM\Software\Classes\Demo",@"HKCR\Demo",@"HKU\Other\Demo"})x.Record(k,"Test",4,new byte[4],4,"");
     }else if(m=="Startup"){
      x.StartupItem("Machine","Run","Test","cmd","Test","Registry");
      x.StartupItem("Machine","Run","Test","cmd","Test","WMI");
     }else if(m=="Services"){
      var f=x.Service("Demo");f[4]="Account";f[5]="demo.exe";f[6]="12";f[24]="Service";f[1]="Demo service";
      x.SummaryRow(f,"Manual","Services.jsonl#1",new string[12]);
     }else if(m=="ScheduledTasks"){
      string xml="<Task><Principals><Principal><UserId>Test</UserId></Principal></Principals><Actions><Exec><Command>foo</Command></Exec></Actions></Task>";
      x.Replay=true;x.Definition(x.Entry("Example","COM"),xml,"COM");x.Definition(x.Entry("Example","File"),xml,"File");
     }else{
      var app=new[]{"Test","1","Publisher","","","Machine","64","MSI","{00000000-0000-0000-0000-000000000001}","","","",""};
      x.ProgramRow(app);x.ProgramRow(app);
     }
    });
    using(var s=File.OpenRead(MatchReport(dir)))using(var z=new ZipArchive(s,ZipArchiveMode.Read)){
     XNamespace ns="http://schemas.openxmlformats.org/spreadsheetml/2006/main";
     Func<string,XDocument> xml=n=>{using(var st=z.GetEntry(n).Open())return XDocument.Load(st);};
     var names=xml("xl/workbook.xml").Descendants(ns+"sheet").Select(el=>(string)el.Attribute("name")).ToArray();
     Require(names.First()=="Summary"&&names.Last()=="Errors"&&names.Length==(m=="Registry"?6:3),"sheet names");
     int total=0;
     for(int i=1;i<=names.Length;i++){
      var sh=xml("xl/worksheets/sheet"+i+".xml");
      var rows=sh.Descendants(ns+"row").ToArray();
      Require(!sh.Descendants(ns+"f").Any(),"formula");
      foreach(var row in rows)Require(row.Elements().Count()==rows[0].Elements().Count(),"column count");
      foreach(var el in sh.Descendants(ns+"c"))Require(System.Text.RegularExpressions.Regex.IsMatch((string)el.Attribute("r"),"^[A-Z]+[0-9]+$"),"bad coordinate");
      if(i==names.Length){
       var lines=File.ReadAllLines(Path.Combine(dir,"Errors.jsonl"));
       Require(rows.Length==lines.Length+1&&lines.Length==c.Problems.Count,"error counts");
       for(int j=0;j<lines.Length;j++)Require(rows[j+1].Descendants(ns+"t").Select(t=>t.Value).SequenceEqual(Results.Values(Results.Parse(lines[j]),GapCols)),"error details");
      }else if(i>1)total+=rows.Length-1;
     }
     Require(total==(m=="Registry"?5:1),"dedup "+total);
     if(m=="ScheduledTasks")XDocument.Load(Directory.GetFiles(dir,"*.xml").Single());
     Console.WriteLine(m+" PASS "+string.Join(" | ",names)+" rows "+total+" matching errors "+c.Problems.Count);
    }
   }finally{if(Directory.Exists(dir)){foreach(var p in Directory.GetFiles(dir))File.Delete(p);Directory.Delete(dir);}}
  }
 }
}
class ReportTests{static void Main(){try{Capture.CheckReports();}catch(Exception e){Console.WriteLine(e);Environment.ExitCode=1;}}}
