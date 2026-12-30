using System;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Collections.Generic;

// One open worksheet at a time, independent of total record count.
sealed class Workbook : IDisposable {
    const string ns="http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    const string rel="http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const string pkg="http://schemas.openxmlformats.org/package/2006/relationships";
    const string mime="application/vnd.openxmlformats-officedocument.spreadsheetml.";
    readonly ZipArchive zip;
    readonly List<string> names=new List<string>();
    XmlWriter w;
    int row,part;
    string title;
    string[] cols;
    readonly int limit;
    public Workbook(Stream s,int maxRows=1000000) {
        zip=new ZipArchive(s,ZipArchiveMode.Create,true);
        limit=maxRows;
    }
    Stream Entry(string path){return zip.CreateEntry(path,CompressionLevel.Fastest).Open();}
    void Put(string path,string xml){
        using(var t=new StreamWriter(Entry(path),new UTF8Encoding(false))) t.Write(xml);
    }
    public void Start(string name,params string[] columns){
        CloseSheet();
        title=name; cols=columns; part=0; Next();
    }
    void Next(){
        CloseSheet();
        names.Add(title+(++part==1?"":" "+part));
        w=XmlWriter.Create(Entry("xl/worksheets/sheet"+names.Count+".xml"),new XmlWriterSettings{
            CloseOutput=true,Encoding=new UTF8Encoding(false),NewLineHandling=NewLineHandling.Entitize});
        w.WriteStartElement("worksheet",ns);
        w.WriteRaw("<sheetViews><sheetView workbookViewId='0' showGridLines='0'><pane ySplit='1' topLeftCell='A2' activePane='bottomLeft' state='frozen'/></sheetView></sheetViews><cols>");
        for(int i=1;i<=cols.Length;i++){
            string c=cols[i-1];
            int width=c.StartsWith("History ")||c=="Image command"||c=="Source / path"||c=="Task"||c=="Install location"||c=="Triggers"||c=="Arguments"||c=="Actions"||c=="Reason"||c=="Differences"||c=="Reference"||c=="Source"||c=="Key"||c=="Data"||c=="Command"||c=="Description"||c=="Value"||c=="Details"?68:c=="Part"||c=="Bytes"?12:32;
            w.WriteRaw("<col min='"+i+"' max='"+i+"' width='"+width+"' customWidth='1'/>");
        }
        w.WriteRaw("</cols>");
        w.WriteStartElement("sheetData",ns);
        row=0; Add(cols);
    }
    static readonly Regex escape=new Regex("_[xX][0-9a-fA-F]{4}_|[\\x00-\\x08\\x0B\\x0C\\x0E-\\x1F\\uFFFE\\uFFFF]|[\\uD800-\\uDBFF](?![\\uDC00-\\uDFFF])|(?<![\\uD800-\\uDBFF])[\\uDC00-\\uDFFF]",RegexOptions.Compiled);
    static string Safe(string s){
        return escape.Replace(s,m=>m.Length>1?"_x005F_"+m.Value.Substring(1):"_x"+((int)m.Value[0]).ToString("X4")+"_");
    }
    static string Column(int index){
        string name="";
        for(int n=index+1;n>0;n=(n-1)/26)name=(char)('A'+(n-1)%26)+name;
        return name;
    }
    public void Add(params string[] values){
        if(row>=limit)Next();
        ++row;
        w.WriteStartElement("row",ns);
        w.WriteAttributeString("r",row.ToString());
        if(row==1){w.WriteAttributeString("ht","25");w.WriteAttributeString("customHeight","1");}
        for(int i=0;i<values.Length;i++){
            string v=values[i]??"";
            if(v.Length>32767)v=v.Substring(0,32000)+" [see JSONL]";
            w.WriteRaw("<c r='"+Column(i)+row+"' s='"+(row==1?1:row%2==0?0:2)+"' t='inlineStr'><is><t xml:space='preserve'>");
            w.WriteString(Safe(v));
            w.WriteRaw("</t></is></c>");
        }
        w.WriteEndElement();
    }
    void CloseSheet(){
        if(w==null)return;
        w.WriteEndElement();
        w.WriteRaw("<autoFilter ref='A1:"+Column(cols.Length-1)+row+"'/>");
        w.WriteEndElement(); w.Dispose(); w=null;
    }
    public void Finish(){
        CloseSheet();
        Put("_rels/.rels","<Relationships xmlns='"+pkg+"'><Relationship Id='rId1' Type='"+rel+"/officeDocument' Target='xl/workbook.xml'/></Relationships>");
        Put("xl/styles.xml","<styleSheet xmlns='"+ns+@"'>
<fonts count='2'><font><sz val='11'/><color rgb='FF18334A'/><name val='Calibri'/></font><font><b/><sz val='11'/><color rgb='FFFFFFFF'/><name val='Calibri'/></font></fonts>
<fills count='4'><fill><patternFill patternType='none'/></fill><fill><patternFill patternType='gray125'/></fill><fill><patternFill patternType='solid'><fgColor rgb='FF105864'/></patternFill></fill><fill><patternFill patternType='solid'><fgColor rgb='FFEDF6F7'/></patternFill></fill></fills>
<borders count='1'><border/></borders><cellStyleXfs count='1'><xf numFmtId='0' fontId='0' fillId='0' borderId='0'/></cellStyleXfs>
<cellXfs count='3'><xf xfId='0' fontId='0' fillId='0' borderId='0' numFmtId='49'/><xf xfId='0' fontId='1' fillId='2' borderId='0' numFmtId='49' applyFill='1' applyFont='1'/><xf xfId='0' fontId='0' fillId='3' borderId='0' numFmtId='49' applyFill='1'/></cellXfs>
<cellStyles count='1'><cellStyle name='Normal' xfId='0' builtinId='0'/></cellStyles></styleSheet>");
        string types="<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'><Default Extension='rels' ContentType='application/vnd.openxmlformats-package.relationships+xml'/><Default Extension='xml' ContentType='application/xml'/><Override PartName='/xl/workbook.xml' ContentType='"+mime+"sheet.main+xml'/><Override PartName='/xl/styles.xml' ContentType='"+mime+"styles+xml'/>";
        string book="<workbook xmlns='"+ns+"' xmlns:r='"+rel+"'><bookViews><workbookView/></bookViews><sheets>";
        string links="<Relationships xmlns='"+pkg+"'><Relationship Id='styles' Type='"+rel+"/styles' Target='styles.xml'/>";
        for(int i=1;i<=names.Count;i++){
            string p="worksheets/sheet"+i+".xml";
            types+="<Override PartName='/xl/"+p+"' ContentType='"+mime+"worksheet+xml'/>";
            book+="<sheet name='"+names[i-1]+"' sheetId='"+i+"' r:id='rId"+i+"'/>";
            links+="<Relationship Id='rId"+i+"' Type='"+rel+"/worksheet' Target='"+p+"'/>";
        }
        Put("[Content_Types].xml",types+"</Types>");
        Put("xl/workbook.xml",book+"</sheets></workbook>");
        Put("xl/_rels/workbook.xml.rels",links+"</Relationships>");
    }
    public void Dispose(){try{if(w!=null)w.Dispose();}finally{zip.Dispose();}}
}
