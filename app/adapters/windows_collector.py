
import json
import subprocess
import tempfile
from pathlib import Path


class WindowsSecurityEventCollector:

    def collect(
        self,
        max_events: int = 100,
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

    if ($eventId -eq "4663") {
        $record.subject_sid = $data.SubjectUserSid
        $record.subject_username = $data.SubjectUserName
        $record.subject_domain = $data.SubjectDomainName
        $record.subject_logon_id = $data.SubjectLogonId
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

    return $record
}

$fileEvents = @(
    Get-WinEvent -FilterHashtable @{
        LogName = 'Security'
        Id = 4663
    } -MaxEvents MAX_EVENTS
)

$output = [System.Collections.Generic.List[object]]::new()
$seenLogons = @{}

foreach ($fileEvent in $fileEvents) {
    $fileRecord = Convert-SecurityEvent $fileEvent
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
    ).LocalDateTime

    $startTime = $fileTime.AddHours(-CORRELATION_HOURS)

    $loginEvents = @(
        Get-WinEvent -FilterHashtable @{
            LogName = 'Security'
            Id = 4624
            StartTime = $startTime
            EndTime = $fileTime
        } -MaxEvents 1000 |
        Sort-Object TimeCreated -Descending
    )

    foreach ($loginEvent in $loginEvents) {
        $loginRecord = Convert-SecurityEvent $loginEvent

        $sameSid = (
            $loginRecord.target_sid -eq $sid
        )

        $sameLogon = (
            [string]$loginRecord.target_logon_id -ieq $logonId
        )

        if ($sameSid -and $sameLogon) {
            $key = "$sid|$logonId"

            if (-not $seenLogons.ContainsKey($key)) {
                $seenLogons[$key] = $true
                $output.Add($loginRecord)
            }

            break
        }
    }
}

ConvertTo-Json -InputObject @($output.ToArray()) -Depth 5 -Compress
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
                timeout=120,
            )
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
