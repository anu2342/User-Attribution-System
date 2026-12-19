$events = Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4663
} -MaxEvents 10

$events | Select-Object Id, RecordId, TimeCreated |
    ConvertTo-Json -Compress