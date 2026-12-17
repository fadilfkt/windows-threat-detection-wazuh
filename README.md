# Windows Endpoint Threat Detection and Incident Response using Wazuh

A home SOC lab that collects Windows 11 security logs, detects five simulated attack behaviours and documents three investigations.

> All activity was simulated safely on my own laptop. No malware was used and no external systems were targeted.

## Results

| # | Simulation | Wazuh rule | Level | MITRE ATT&CK |
|---|---|---|---|---|
| 1 | Repeated failed logins | 60204 | 10 | T1110.001 Password Guessing |
| 2 | Base64-encoded PowerShell | 92057 | 12 | T1059.001 PowerShell, T1027.010 Command Obfuscation |
| 3 | New local administrator account | 60109, 60154 | 8, 12 | T1136.001 Local Account, T1098.007 Additional Local or Domain Groups |
| 4 | Unauthorised file change | 550, 554 | 7, 5 | T1565.001 Stored Data Manipulation |
| 5 | Program disguised as `svchost.exe` | 61618, 92207 | 12, 12 | T1036.005 Masquerading, T1033 System Owner/User Discovery |

I also investigated a level 15 alert and closed it as a **false positive**. See [IR-002](incident-reports/IR-002-encoded-powershell.md).

## Architecture

```mermaid
flowchart LR
  subgraph WIN["Windows 11 endpoint"]
    A["Security log"] --> D["Wazuh agent"]
    B["Sysmon"] --> D
    C["PowerShell log"] --> D
    F["File integrity monitoring"] --> D
  end
  subgraph WSL["Ubuntu 24.04 on WSL2"]
    E["Wazuh manager: rules and alerts"] --> G["alerts.json"]
  end
  D -- "TCP 1514" --> E
  G --> H["PowerShell alert reader"]
```

This lab runs the **Wazuh manager only**. The indexer and web dashboard were left out because the laptop has 8 GB of RAM and only 1.6 GB was free. Alerts were investigated from `alerts.json` using a [PowerShell script](scripts/Show-Recent.ps1).

## Tools

| Tool | Purpose |
|---|---|
| Wazuh manager and agent 4.14.11 | Log analysis, detection rules, file integrity monitoring |
| Sysmon (built into Windows 11) | Detailed process, network and file events |
| Windows Event Logs | Logins and account changes |
| PowerShell 5.1 | Simulations and alert review |
| WSL2 with Ubuntu 24.04 | Hosts the Wazuh manager |
| MITRE ATT&CK | Classifies the behaviour |

## Installation

Commands marked **Windows** run in PowerShell as administrator. Commands marked **Ubuntu** run as root inside WSL.

**1. Install Ubuntu (Windows), then restart**

```powershell
wsl --install -d Ubuntu-24.04
```

**2. Limit WSL memory (Windows)**

```powershell
"[wsl2]","memory=2GB","processors=4","swap=2GB" | Set-Content "$env:USERPROFILE\.wslconfig" -Encoding ascii
wsl --shutdown
wsl -d Ubuntu-24.04 -u root
```

**3. Install the Wazuh manager (Ubuntu)**

```bash
apt-get update && apt-get install -y gnupg apt-transport-https curl
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list && apt-get update
apt-get install -y wazuh-manager=4.14.11-1
```

In `/var/ossec/etc/ossec.conf`, set `<enabled>no</enabled>` for `vulnerability-detection` and `indexer`, and set `<logall_json>yes</logall_json>`. Then start the manager:

```bash
systemctl daemon-reload && systemctl enable --now wazuh-manager
```

**4. Install the agent (Windows)**

```powershell
$msi = "$env:TEMP\wazuh-agent-4.14.11-1.msi"
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi" -OutFile $msi
Get-AuthenticodeSignature $msi
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=127.0.0.1 WAZUH_AGENT_NAME=WIN11-LAB"
Start-Service WazuhSvc
```

**5. Enable Sysmon (Windows)**

Download `sysmonconfig-export.xml` from [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config), then run:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart
sysmon -i C:\SOC-Lab\sysmonconfig.xml
```

**6. Enable Windows logging (Windows)**

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
$k="HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item $k -Force | Out-Null
Set-ItemProperty $k -Name EnableScriptBlockLogging -Value 1 -Type DWord
```

**7. Send the logs to Wazuh**

Add [these settings](config/agent-ossec-additions.xml) to the agent's `ossec.conf`, then run `Restart-Service WazuhSvc`.

## Documentation

- [Detection scenarios and commands](docs/detection-scenarios.md)
- [MITRE ATT&CK mapping](docs/mitre-attack-mapping.md)
- [Screenshots](screenshots)

### Incident reports

- [IR-001: Repeated failed logins](incident-reports/IR-001-brute-force.md)
- [IR-002: Encoded PowerShell command](incident-reports/IR-002-encoded-powershell.md)
- [IR-003: New account added to Administrators](incident-reports/IR-003-rogue-admin-account.md)

## Lessons learned

- **Alert level is not the same as risk.** The highest alert, level 15, was PowerShell's own temporary test file.
- **Automatic MITRE tags need checking.** Several Wazuh tags did not match what happened, so I mapped the behaviour myself.
- **Logging must be planned.** The detections depended on Sysmon, audit policies and the right log sources.
- **Hardware shapes design.** I measured free memory first and chose a smaller deployment instead of forcing a full one.
- **Linking events matters.** Event 4732 did not show the new member's name, so I matched its security ID to event 4720.

## Limitations

- There is one endpoint and no web dashboard.
- The SIEM runs on the same laptop it monitors. In production it should be separate, so an attacker on the endpoint cannot tamper with the logs.
- File integrity alerts show what changed and when, but not who changed it. Wazuh's `whodata` option could add this.
- The simulations were simple and run by me, so they do not measure detection of a real attacker.
