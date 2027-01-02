
import json
import subprocess
import tempfile
from pathlib import Path


class WindowsSecurityEventCollector:

    def collect(
        self,
        max_events: int = 1000,
        correlation_hours: int = 168,
    ):
        if not 1 <= max_events <= 1000:
            raise ValueError(
                "max_events must be between 1 and 1000"
            )

        if not 1 <= correlation_hours <= 720:
            raise ValueError(
                "correlation_hours must be between 1 and 720"
            )

        script = r'''
$ErrorActionPreference = 'Stop'

$bootTime = (
    Get-CimInstance -ClassName Win32_OperatingSystem
).LastBootUpTime.ToUniversalTime()

$bootTimestamp = $bootTime.ToString('o')

function Convert-SecurityEvent($event) {
    [xml]$xml = $event.ToXml()
    $data = @{}

    foreach ($item in $xml.Event.EventData.Data) {
        $data[[string]$item.Name] = [string]$item.'#text'
    }

    $eventId = [string]$xml.Event.System.EventID

    $record = @{
        event_id = $eventId
        record_id = [string]$xml.Event.System.EventRecordID
        timestamp = [string]$xml.Event.System.TimeCreated.SystemTime
        provider_name = [string]$xml.Event.System.Provider.Name
        channel = [string]$xml.Event.System.Channel
        computer = [string]$xml.Event.System.Computer
        event_version = [string]$xml.Event.System.Version
        raw_xml = $event.ToXml()
    }

    if ($eventId -in @("4663", "4660")) {
        $record.subject_sid = $data.SubjectUserSid
        $record.subject_username = $data.SubjectUserName
        $record.subject_domain = $data.SubjectDomainName
        $record.subject_logon_id = $data.SubjectLogonId
        $record.handle_id = $data.HandleId
        $record.object_type = $data.ObjectType
        $record.object_name = $data.ObjectName
        $record.access_mask = $data.AccessMask
        $record.process_id = $data.ProcessId
        $record.process_name = $data.ProcessName
    }
    elseif ($eventId -eq "4624") {
        $record.target_sid = $data.TargetUserSid
        $record.target_username = $data.TargetUserName
        $record.target_domain = $data.TargetDomainName
        $record.target_logon_id = $data.TargetLogonId
        $record.logon_type = $data.LogonType
        $record.authentication_package = $data.AuthenticationPackageName
        $record.workstation_name = $data.WorkstationName
        $record.ip_address = $data.IpAddress
    }

    $eventTime = [DateTimeOffset]::Parse(
        $record.timestamp
    ).UtcDateTime

    if ($eventTime -ge $bootTime) {
        $record.boot_started_at = $bootTimestamp
    }

    return $record
}

try {
    # Query file-access events only once.
    try {
        $fileEvents = @(
            Get-WinEvent -FilterHashtable @{
                LogName = 'Security'
                Id = @(4663, 4660)
            } -MaxEvents MAX_EVENTS -ErrorAction Stop
        )
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') {
            $fileEvents = @()
        }
        else {
            throw
        }
    }

    if ($fileEvents.Count -eq 0) {
        Write-Output "[]"
        exit 0
    }

    $fileRecords = @(
        foreach ($event in $fileEvents) {
            Convert-SecurityEvent $event
        }
    )

    # Determine the earliest and latest file event timestamps.
    $fileTimes = @(
        foreach ($record in $fileRecords) {
            [DateTimeOffset]::Parse(
                $record.timestamp
            ).LocalDateTime
        }
    )

    $startTime = ($fileTimes | Measure-Object -Minimum).Minimum
    $endTime = ($fileTimes | Measure-Object -Maximum).Maximum

    $startTime = $startTime.AddHours(-CORRELATION_HOURS)

    # Query login events once for the entire correlation window.
    $loginEvents = @(
        Get-WinEvent -FilterHashtable @{
            LogName = 'Security'
            Id = 4624
            StartTime = $startTime
            EndTime = $endTime
        } -MaxEvents 10000 -ErrorAction SilentlyContinue
    )

    $loginRecords = @(
        foreach ($event in $loginEvents) {
            Convert-SecurityEvent $event
        }
    )

    $output = [System.Collections.Generic.List[object]]::new()
    $seenLogons = @{}

    foreach ($fileRecord in $fileRecords) {
        $output.Add($fileRecord)

        $sid = [string]$fileRecord.subject_sid
        $logonId = [string]$fileRecord.subject_logon_id

        if (
            [string]::IsNullOrWhiteSpace($sid) -or
            [string]::IsNullOrWhiteSpace($logonId)
        ) {
            continue
        }

        $fileTime = [DateTimeOffset]::Parse(
            $fileRecord.timestamp
        ).UtcDateTime

        $matchingLogin = $null
        $matchingLoginTime = [DateTime]::MinValue

        foreach ($login in $loginRecords) {
            if (
                $login.target_sid -ne $sid -or
                [string]$login.target_logon_id -ine $logonId
            ) {
                continue
            }

            $loginTime = [DateTimeOffset]::Parse(
                $login.timestamp
            ).UtcDateTime

            if (
                $loginTime -le $fileTime -and
                $loginTime -gt $matchingLoginTime
            ) {
                $matchingLogin = $login
                $matchingLoginTime = $loginTime
            }
        }

        if ($null -ne $matchingLogin) {
            $key = "$sid|$logonId"

            if (-not $seenLogons.ContainsKey($key)) {
                $seenLogons[$key] = $true
                $output.Add($matchingLogin)
            }
        }
    }

    ConvertTo-Json -InputObject @($output.ToArray()) `
        -Depth 5 -Compress
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
'''

        script = script.replace(
            "MAX_EVENTS", str(max_events)
        ).replace(
            "CORRELATION_HOURS", str(correlation_hours)
        )

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".ps1",
            encoding="utf-8",
            delete=False,
        ) as file:
            file.write(script)
            script_path = Path(file.name)

        try:
            result = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(script_path),
                ],
                capture_output=True,
                text=True,
                timeout=180,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                "Windows Security event collection exceeded "
                "180 seconds"
            ) from exc
        finally:
            script_path.unlink(missing_ok=True)

        if result.returncode != 0:
            raise RuntimeError(
                "Windows Security event collection failed: "
                + result.stderr.strip()
            )

        output = result.stdout.strip()

        if not output:
            return []

        try:
            events = json.loads(output)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                "Could not parse Windows event data: "
                + output[:500]
            ) from exc

        if isinstance(events, dict):
            events = [events]

        return events
