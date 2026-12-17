# Detection scenarios

Run these only on a device you own. All commands use PowerShell as administrator.

## 1. Repeated failed logins

```powershell
1..12 | ForEach-Object { net use '\\127.0.0.1\IPC$' /user:lab_fakeuser "WrongPass$_" }
```

Tries 12 wrong passwords for a user that does not exist.

- **Windows evidence:** Security Event ID 4625, logon type 3
- **Wazuh:** rule 60204, level 10

## 2. Encoded PowerShell

```powershell
$cmd = 'Write-Output "SOC lab test - harmless"; Get-Date'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand $enc
```

Hides a harmless command with Base64, then runs it.

- **Windows evidence:** Sysmon Event ID 1
- **Wazuh:** rule 92057, level 12

## 3. New administrator account

```powershell
New-LocalUser -Name lab_testuser -NoPassword -Disabled -Description "SOC lab test"
Add-LocalGroupMember -Group Administrators -Member lab_testuser
```

Creates a disabled account and adds it to Administrators.

- **Windows evidence:** Security Event IDs 4720 and 4732
- **Wazuh:** rules 60109 (level 8) and 60154 (level 12)
- **Clean up:** `Remove-LocalUser -Name lab_testuser`

## 4. Unauthorised file change

```powershell
Add-Content C:\SOC-Lab\Confidential\payroll.txt "UNAUTHORISED CHANGE - lab simulation"
Set-Content C:\SOC-Lab\Confidential\unknown_file.txt "Dummy file added during lab"
```

Edits a dummy file and adds a new one in a monitored folder.

- **Evidence:** Wazuh file integrity monitoring, including SHA256 values before and after
- **Wazuh:** rules 550 (level 7) and 554 (level 5)

## 5. Disguised program

```powershell
Copy-Item C:\Windows\System32\whoami.exe C:\Users\Public\svchost.exe
& C:\Users\Public\svchost.exe
```

Runs a harmless Windows tool under the name of a system process.

- **Windows evidence:** Sysmon Event ID 1. `Image` shows `svchost.exe`, but `OriginalFileName` shows `whoami.exe`
- **Wazuh:** rules 61618 and 92207, both level 12
- **Clean up:** `Remove-Item C:\Users\Public\svchost.exe`
