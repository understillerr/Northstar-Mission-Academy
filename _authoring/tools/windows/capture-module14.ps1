# Read-only: list Windows event logs, their size limits, record counts and oldest event.
$logs = 'Security', 'System', 'Application', 'Windows PowerShell',
        'Microsoft-Windows-PowerShell/Operational',
        'Microsoft-Windows-Sysmon/Operational',
        'Microsoft-Windows-TaskScheduler/Operational',
        'Microsoft-Windows-Windows Defender/Operational',
        'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
foreach ($l in $logs) {
    try {
        $i = Get-WinEvent -ListLog $l -ErrorAction Stop
        try {
            $o = (Get-WinEvent -LogName $l -MaxEvents 1 -Oldest -ErrorAction Stop).TimeCreated.ToString('yyyy-MM-dd')
        } catch { $o = 'none' }
        '{0}|{1}|{2}|{3}|{4}|{5}' -f $i.LogName, $i.IsEnabled, $i.LogMode,
            [math]::Round($i.MaximumSizeInBytes / 1MB, 1), $i.RecordCount, $o
    } catch {
        '{0}|ERROR {1}' -f $l, $_.Exception.Message
    }
}
