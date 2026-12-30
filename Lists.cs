using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Security.Cryptography;
using System.Globalization;
using System.Web.Script.Serialization;
using System.Collections.Generic;

sealed partial class Capture {
    public class Bundle {public string version{get;set;}public string date{get;set;}public Item[] files{get;set;}}
    public class Item {public string path{get;set;}public string sha256{get;set;}public string source{get;set;}public string license{get;set;}}
    static readonly string[] paths={"ioc/hashes.json","ioc/paths.json","ioc/domains.json","lists/baseline.json","lists/drivers.json","lists/tools.json"};
    readonly Dictionary<string,HashSet<string>> lists=new Dictionary<string,HashSet<string>>(StringComparer.OrdinalIgnoreCase);
    static byte[] Small(string path){
        if(new FileInfo(path).Length>4000000)throw new InvalidDataException("Rule file exceeds 4 MB");
        return File.ReadAllBytes(path);
    }
    internal static bool ValidManifest(byte[] bytes,byte[] sig){
        using(var pub=new RSACryptoServiceProvider()){
            pub.PersistKeyInCsp=false;
            using(var reader=new StreamReader(typeof(Capture).Assembly.GetManifestResourceStream("Publisher.xml")))pub.FromXmlString(reader.ReadToEnd());
            return pub.VerifyData(bytes,CryptoConfig.MapNameToOID("SHA256"),sig);
        }
    }
    internal void RulesStart(string location){
        summaries.Add(new[]{"Embedded rules","5.0.0 / 2026-12-30"});
        if((DateTime.UtcNow.Date-new DateTime(2026,12,30)).TotalDays>30)Note("Built-in rules","PARTIAL","Embedded rules older than 30 days.");
        if(!Directory.Exists(location)){summaries.Add(new[]{"Signed lists","Not installed. Built-in rules only."});return;}
        try{
            byte[] data=Small(Path.Combine(location,"manifest.json")),sig=Small(Path.Combine(location,"manifest.sig"));
            if(!ValidManifest(data,sig))throw new InvalidDataException("Rule signature rejected");
            var decoder=new JavaScriptSerializer{MaxJsonLength=4000000};
            var m=decoder.Deserialize<Bundle>(Encoding.UTF8.GetString(data));
            DateTime stamp=DateTime.ParseExact(m.date,"yyyy-MM-dd",CultureInfo.InvariantCulture);
            if(m.files.Length!=paths.Length||stamp>DateTime.UtcNow.Date.AddDays(1))throw new InvalidDataException("Invalid list manifest");
            foreach(string fixedName in paths){
                var item=m.files.Single(x=>x.path==fixedName);
                var content=Small(Path.Combine(location,fixedName));
                using(var sha=SHA256.Create())if(!item.sha256.Equals(BitConverter.ToString(sha.ComputeHash(content)).Replace("-",""),StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("List hash rejected: "+fixedName);
                var values=decoder.Deserialize<string[]>(Encoding.UTF8.GetString(content).TrimStart('\ufeff'));
                var h=new HashSet<string>(values.Where(x=>!string.IsNullOrWhiteSpace(x)),StringComparer.OrdinalIgnoreCase);
                lists[fixedName]=h;
            }
            summaries.Add(new[]{"Signed lists",m.version+" / "+m.date+" / verified"});
            foreach(var pair in lists)summaries.Add(new[]{pair.Key,pair.Value.Count==0?"Not checked (empty list)":pair.Value.Count+" entries"});
            if((DateTime.UtcNow.Date-stamp).TotalDays>30)Note("Signed lists","PARTIAL","List date is older than 30 days.");
        }catch(Exception e){lists.Clear();summaries.Add(new[]{"Signed lists","Rejected. Built-in rules only."});Note("Rule package","ERROR",e.Message);}
    }
    bool Listed(string path,string value){
        HashSet<string> h;return !string.IsNullOrEmpty(value)&&lists.TryGetValue(path,out h)&&h.Contains(value);
    }
    void Indicators(string[] binary){
        if(lists.Count==0)return;
        string why="";
        if(Listed("ioc/hashes.json",binary[4]))why="SHA-256";
        else if(Listed("lists/drivers.json",binary[4]))why="Driver digest";
        else if(Listed("ioc/paths.json",binary[3]))why="Path";
        else if(lists["ioc/domains.json"].Count>0){
            foreach(var token in (binary[2]??"").Split(' ','"','\t')){
                Uri url;
                if(Uri.TryCreate(token,UriKind.Absolute,out url)&&Listed("ioc/domains.json",url.Host)){why="Domain";break;}
            }
        }
        if(lists.Any(x=>x.Value.Count>0&&(x.Key.StartsWith("ioc/")||x.Key=="lists/drivers.json")))checkedFamilies.Add("Indicator");
        if(why!="")Finding(new[]{"Binary",binary[1],"",binary[2]},binary[0],"Medium","Indicator",why+" matched a signed list.","Context");
    }
}
