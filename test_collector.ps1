function Convert-SecurityEvent($event) {
    [xml]$xml = $event.ToXml()

    $data = @{}

    foreach ($item in $xml.Event.EventData.Data) {
        $data[[string]$item.Name] = [string]$item.'#text'
    }

    return @{
        event_id = [string]$xml.Event.System.EventID
        record_id = [string]$xml.Event.System.EventRecordID
        timestamp = [string]$xml.Event.System.TimeCreated.SystemTime
        subject_sid = $data.SubjectUserSid
        subject_username = $data.SubjectUserName
        subject_logon_id = $data.SubjectLogonId
        object_name = $data.ObjectName
        access_mask = $data.AccessMask
        process_name = $data.ProcessName
    }
}

$events = @(
    Get-WinEvent -FilterHashtable @{
        LogName = 'Security'
        Id = 4663
    } -MaxEvents 10
)

$results = foreach ($event in $events) {
    Convert-SecurityEvent $event
}

ConvertTo-Json -InputObject @($results) -Depth 5