# Shows recent Wazuh alerts for the lab endpoint.
# Load it with:  . .\Show-Recent.ps1
# Example:       Show-Recent -Minutes 10 -MinLevel 5
function Show-Recent([int]$Minutes = 10, [int]$MinLevel = 5) {
    $since = (Get-Date).AddMinutes(-$Minutes).ToString('s')
    wsl -d Ubuntu-24.04 -u root -- tail -n 3000 /var/ossec/logs/alerts/alerts.json |
        ForEach-Object { try { $_ | ConvertFrom-Json } catch {} } |
        Where-Object {
            $_.agent.name -eq 'WIN11-LAB' -and
            $_.timestamp.Substring(0, 19) -ge $since -and
            $_.rule.level -ge $MinLevel -and
            $_.rule.groups -notcontains 'sca'
        } |
        Select-Object -Last 15 |
        Format-List timestamp,
            @{n='Rule';        e={$_.rule.id}},
            @{n='Level';       e={$_.rule.level}},
            @{n='Alert';       e={$_.rule.description}},
            @{n='MITRE';       e={$_.rule.mitre.id -join ', '}},
            @{n='EventID';     e={$_.data.win.system.eventID}},
            @{n='DoneBy';      e={$_.data.win.eventdata.subjectUserName}},
            @{n='Target';      e={$_.data.win.eventdata.targetUserName}},
            @{n='CommandLine'; e={$_.data.win.eventdata.commandLine}},
            @{n='FileCreated'; e={$_.data.win.eventdata.targetFilename}},
            @{n='FileChanged'; e={$_.syscheck.path}}
}
