$ErrorActionPreference = "Stop"

$root = "C:\ProgramData\UAS-USN-Collector"
$log = "$root\logs\scheduled_usn_collection.log"

$env:PYTHONPATH = "$root\code"
$env:PYTHONNOUSERSITE = "1"
$env:PYTHONSAFEPATH = "1"
$env:PATH = "C:\Windows\System32;C:\Windows"

if ((Test-Path $log) -and (Get-Item $log).Length -gt 5242880) {
    Move-Item $log "$log.previous" -Force
}

& "$root\runtime\python.exe" -P -m app.adapters.scheduled_usn *> "$root\logs\last_usn_run.txt"

$result = $LASTEXITCODE

"$(Get-Date -Format o) EXIT=$result" |
    Out-File $log -Append -Encoding UTF8

Get-Content "$root\logs\last_usn_run.txt" |
    Out-File $log -Append -Encoding UTF8

exit $result
