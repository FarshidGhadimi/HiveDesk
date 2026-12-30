using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Collections.Generic;
using System.Web.Script.Serialization;

sealed class Results {
    internal const int Size=250;
    public string[] Fields;
    public List<string[]> Rows=new List<string[]>();
    public List<string> Details=new List<string>();
    public int Hits,Examined;
    internal static Dictionary<string,string> Parse(string line){
        return new JavaScriptSerializer{MaxJsonLength=32000000}.Deserialize<Dictionary<string,string>>(line);
    }
    internal static string[] Values(Dictionary<string,string> data,string[] fields){
        return fields.Select(k=>data.ContainsKey(k)?data[k]:"").ToArray();
    }
    static string Get(Dictionary<string,string> r,string field){
        string v;return r.TryGetValue(field,out v)?v??"":"";
    }
    public static string Describe(string[] fields,string[] row){
        return string.Join("\r\n",fields.Select((name,i)=>name+"   "+(row[i]??"")));
    }
    internal static bool IsRegistry(string name){
        return name.StartsWith("HK",StringComparison.OrdinalIgnoreCase)||name=="Profiles.jsonl"||name=="Service-registry.jsonl";
    }
    // Scan every file. Deserialize only matching page rows or split registry values.
    public static Results Search(string folder,string source,string query,int page,CancellationToken cancel){
        var result=new Results{Fields=new[]{"Key","Name","Type","Data","Key modified UTC","Reference"}};
        string escaped=query.Replace("\\","\\\\").Replace("\"","\\\"").Replace("\n","\\n").Replace("\r","\\r").Replace("\t","\\t");
        foreach(var file in Directory.GetFiles(folder,"*.jsonl").OrderBy(x=>x)){
            string name=Path.GetFileName(file);
            if(source!="All files"&&name!=source)continue;
            bool registry=IsRegistry(name);
            using(var reader=new StreamReader(file,Encoding.UTF8,true,131072)){
                int lineNr=0;
                string line=reader.ReadLine();
                while(line!=null){
                    cancel.ThrowIfCancellationRequested();
                    string reference=name+"#"+(++lineNr);
                    result.Examined++;
                    string first=line;
                    line=reader.ReadLine();
                    string whole=null;
                    if(registry&&line!=null&&line.Contains("\"Part\":\"2\"")){
                        var sb=new StringBuilder(Get(Parse(first),"Data"));int part=2;
                        while(line!=null&&line.Contains("\"Part\":\""+part+"\"")){
                            cancel.ThrowIfCancellationRequested();sb.Append(Get(Parse(line),"Data"));
                            part++;lineNr++;result.Examined++;line=reader.ReadLine();
                        }
                        whole=sb.ToString();
                    }
                    if(query.Length>0&&first.IndexOf(escaped,StringComparison.OrdinalIgnoreCase)<0&&
                       reference.IndexOf(query,StringComparison.OrdinalIgnoreCase)<0&&
                       (whole==null||whole.IndexOf(query,StringComparison.OrdinalIgnoreCase)<0)){
                        if(!first.Contains("\\u")||!Parse(first).Values.Any(v=>v!=null&&v.IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0))continue;
                    }
                    int pos=result.Hits++;
                    if(pos<page*Size||result.Rows.Count>=Size)continue;
                    var obj=Parse(first);
                    if(whole!=null)obj["Data"]=whole;
                    string key=Get(obj,"Key");if(key=="")key=Get(obj,"Source");if(key=="")key=name;
                    string title=Get(obj,"Name");if(title=="")title=Get(obj,"Rule");
                    string data=Get(obj,"Data");if(data=="")data=Get(obj,"PathName");if(data=="")data=Get(obj,"Reason");if(data=="")data=first;
                    string kind=Get(obj,"Type");if(kind=="")kind=Get(obj,"Class");
                    result.Rows.Add(new[]{key,title,kind,data.Length>1024?data.Substring(0,1024)+"…":data,Get(obj,"Key modified UTC"),reference});
                    result.Details.Add(reference+"\r\n"+Describe(obj.Keys.ToArray(),obj.Values.ToArray()));
                }
            }
        }
        return result;
    }
}
