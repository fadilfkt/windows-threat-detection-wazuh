# MITRE ATT&CK mapping

Wazuh adds its own MITRE tags to alerts. I compared each tag with the behaviour and recorded where I disagreed.

| Behaviour | My mapping | Wazuh tag | Why |
|---|---|---|---|
| Repeated failed logins | T1110.001 Password Guessing | T1110 | Different passwords were tried against one account |
| Single failed login | Not mapped alone | T1531 | No account access was removed |
| PowerShell execution | T1059.001 PowerShell | T1059.001 | PowerShell ran the command |
| Base64 encoding | T1027.010 Command Obfuscation | Not tagged | Encoding hid the readable command |
| Account creation | T1136.001 Local Account | T1098 | A new account was created |
| Added to Administrators | T1098.007 Additional Local or Domain Groups | T1484 | The device is not in a domain, so no domain policy changed |
| File modified | T1565.001 Stored Data Manipulation | T1565.001 | Stored data was changed |
| File added | Not mapped | Not tagged | Adding a file does not prove a technique |
| Disguised `svchost.exe` | T1036.005 Masquerading | T1055 | The program copied a trusted name. No process injection took place |
| Program in `Users\Public` | Not mapped alone | T1105 | The file was copied locally, not brought in from outside |
| Running `whoami` | T1033 System Owner/User Discovery | Not tagged | The program displays the current user |
