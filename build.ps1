param([ValidateSet("x64","x86")] [string]$Platform="x64",[switch]$Test)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$compiler="$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe"
$argsList=@('/nologo','/optimize+',"/platform:$Platform",'/r:System.IO.Compression.dll','/r:System.Management.dll','/r:System.Data.dll','/r:System.Windows.Forms.dll','/r:System.Drawing.dll','/r:System.ServiceProcess.dll','/resource:mark.png,mark.png','/r:System.Web.Extensions.dll','/r:System.Xml.Linq.dll','/r:Microsoft.CSharp.dll','Inventory.cs','Startup.cs','Scheduled.cs','Applications.cs','/resource:Publisher.xml,Publisher.xml','Lists.cs','Rules.cs','Catalog.cs','Detection.cs','Recovery.cs','Triage.cs','Snapshot.cs','Browser.cs','Case.cs','Analysis.cs','Binary.cs','Enrich.cs','Evidence.cs','Services.cs','Files.cs','HiveReader.cs','Capture.cs','Workbook.cs','Desktop.cs')
$output=Join-Path $PSScriptRoot "bin\$Platform"
New-Item -ItemType Directory -Force -Path $output | Out-Null
& $compiler /target:winexe "/out:$output\HiveDesk.exe" /win32manifest:app.manifest /win32icon:HiveDesk.ico @argsList
if($LASTEXITCODE){throw "Build failed"}
if($Test){
    & $compiler /target:exe /main:ReportTests "/out:$output\Tests.exe" @argsList Tests.cs
    if($LASTEXITCODE){throw "Test compilation failed"}
    & "$output\Tests.exe"
    if($LASTEXITCODE){throw "Tests failed"}
}
