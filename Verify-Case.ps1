param([Parameter(Mandatory=$true)][string]$CaseFolder)
$ErrorActionPreference = 'Stop'
$root = Get-Item -LiteralPath $CaseFolder
if (-not $root.PSIsContainer) { throw 'Expected a case directory' }
$manifest = Join-Path $root.FullName 'SHA256SUMS.txt'
$expected = @{}
foreach ($line in Get-Content -LiteralPath $manifest -Encoding UTF8) {
    if ($line -notmatch '^([a-fA-F0-9]{64})  ([^\\/:]+)$') { throw 'Invalid checksum entry' }
    $name = $Matches[2]
    $digest = $Matches[1]
    if ($expected.ContainsKey($name) -or $name -in @('.', '..', 'SHA256SUMS.txt')) { throw 'Unexpected checksum entry' }
    $expected.Add($name,$digest)
}
if (-not $expected.ContainsKey('Report.xlsx') -and -not $expected.ContainsKey($root.Name+'.xlsx') -and @($expected.Keys | Where-Object { $_ -like 'HiveDesk_*.xlsx' }).Count -ne 1) { throw 'Report missing from manifest' }
foreach ($item in Get-ChildItem -LiteralPath $root.FullName -Force) {
    if ($item.Name -eq 'SHA256SUMS.txt') { continue }
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Unexpected directory or link $($item.Name)" }
    if (-not $expected.ContainsKey($item.Name)) { throw "Unlisted file $($item.Name)" }
    if ((Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -ne $expected[$item.Name]) { throw "Hash mismatch $($item.Name)" }
    $expected.Remove($item.Name)
}
if ($expected.Count) { throw "Missing files $($expected.Keys -join ', ')" }
Write-Output 'All case files match the supplied manifest. Verify the manifest against an independent copy.'
