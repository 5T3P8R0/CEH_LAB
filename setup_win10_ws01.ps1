# =====================================================================
#  CONSOLIDATED WINDOWS 10/11 BASE-IMAGE SETUP  (workstation WS01)
#  ONE Windows 10 or 11 Enterprise Evaluation image for the domain-joined
#  client used in Module 06 (system hacking). It is a separate base ISO
#  from the server because a workstation can't be the same image as the DC.
#
#  PHASE-AWARE — run again after the domain-join reboot:
#      Phase 1  workgroup PC -> set IP/DNS, firewall, join tealbrook.lab
#               as WS01, reboot
#      Phase 2  WS01 (domain) -> local-admin, RDP/WinRM, two priv-esc
#               holes, auditing, LLMNR trigger, flags
#
#  Run each time in an elevated PowerShell:
#      Set-ExecutionPolicy -Scope Process Bypass -Force
#      .\setup_win10_ws01.ps1
#
#  Static IP 10.10.30.50/24, DNS -> the DC 10.10.30.30.
#  SAFETY: lab only, isolated network. The priv-esc "holes" are
#  misconfigurations to SPOT; no real malware ships with this.
# =====================================================================

$ErrorActionPreference = "Stop"
$MarkerDir  = "C:\LabState"
$DoneMarker = "$MarkerDir\ws01_phase2_done.txt"
New-Item -ItemType Directory -Path $MarkerDir -Force | Out-Null

$inDomain = ((Get-CimInstance Win32_ComputerSystem).Domain -eq "tealbrook.lab")

# =====================================================================
#  PHASE 1 — network + domain join (reboots)
# =====================================================================
if (-not $inDomain) {
    Write-Host "=== Phase 1: network config + domain join ==="
    $if = (Get-NetAdapter | Where-Object Status -eq "Up" | Select-Object -First 1).Name
    New-NetIPAddress -InterfaceAlias $if -IPAddress 10.10.30.50 -PrefixLength 24 -DefaultGateway 10.10.30.1 -EA SilentlyContinue
    Set-DnsClientServerAddress -InterfaceAlias $if -ServerAddresses 10.10.30.30

    New-NetFirewallRule -DisplayName "LAB Allow ICMPv4" -Protocol ICMPv4 -IcmpType 8 -Direction Inbound -Action Allow -Profile Any -EA SilentlyContinue | Out-Null
    Enable-NetFirewallRule -DisplayGroup "File and Printer Sharing" -EA SilentlyContinue

    Write-Host "Joining tealbrook.lab as WS01 (enter TEALBROOK\Administrator). The PC reboots; re-run for Phase 2."
    Add-Computer -DomainName "tealbrook.lab" -NewName "WS01" `
        -Credential (Get-Credential -Message "Enter TEALBROOK\Administrator") -Force -Restart
    return
}

# =====================================================================
#  PHASE 2 — system-hacking setup (after the PC has rejoined as WS01)
# =====================================================================
if ($inDomain -and -not (Test-Path $DoneMarker)) {
    Write-Host "=== Phase 2: local-admin, remote access, priv-esc holes, auditing, LLMNR trigger ==="

    # 2a. Make a domain user the LOCAL admin (enables pass-the-hash / lateral movement)
    Add-LocalGroupMember -Group "Administrators" -Member "TEALBROOK\p.sharma" -EA SilentlyContinue

    # 2b. RDP + WinRM (lateral movement targets)
    Set-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -Value 0
    Enable-NetFirewallRule -DisplayGroup "Remote Desktop"
    Enable-PSRemoting -Force -SkipNetworkProfileCheck

    # 2c. Unquoted service path with a user-writable folder (priv-esc hole to SPOT)
    New-Item -ItemType Directory -Path "C:\Program Files\Teal Sync\bin" -Force | Out-Null
    icacls "C:\Program Files\Teal Sync" /grant "Users:(OI)(CI)M" | Out-Null
    sc.exe create TealSync binPath= "C:\Program Files\Teal Sync\bin\tealsvc.exe" start= auto

    # 2d. SYSTEM scheduled task whose script is user-writable (another hole)
    New-Item -ItemType Directory -Path "C:\Scripts" -Force | Out-Null
    icacls "C:\Scripts" /grant "Users:(OI)(CI)M" | Out-Null
    Set-Content "C:\Scripts\nightly.ps1" -Value "# nightly maintenance placeholder"
    schtasks /Create /TN "TealNightly" /TR "powershell -File C:\Scripts\nightly.ps1" /SC DAILY /ST 02:00 /RU SYSTEM /F

    # 2e. Turn on auditing so the 'covering tracks' phase has logs to clear
    auditpol /set /category:* /success:enable /failure:enable

    # 2f. LLMNR trigger: p.sharma periodically reaches a name DNS can't resolve
    $act = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c dir \\fileshare01\data"
    $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
            -RepetitionInterval (New-TimeSpan -Minutes 3)
    Register-ScheduledTask -TaskName "TealShareCheck" -Action $act -Trigger $trg `
      -User "TEALBROOK\p.sharma" -Password "Welcome@123" -RunLevel Limited -Force

    # 2g. Local-admin foothold flag
    Set-Content "C:\Users\Administrator\Desktop\flag_ws01.txt" -Value "FLAG{local_admin_via_reused_domain_creds}"

    # 2h. NTFS Alternate Data Stream (hiding-data task)
    New-Item -ItemType Directory -Path "C:\Shares\Public" -Force | Out-Null
    Set-Content "C:\Shares\Public\meeting_notes.txt" -Value "Weekly ops sync notes. Nothing to see here."
    cmd /c 'echo FLAG{alternate_data_streams_hide_files} > C:\Shares\Public\meeting_notes.txt:stash.txt'

    Set-Content -Path $DoneMarker -Value (Get-Date)
    Write-Host "Phase 2 done: p.sharma is local admin, RDP/WinRM on, two priv-esc holes, auditing on, LLMNR trigger scheduled, flags placed. Snapshot the VM now."
    return
}

if ($inDomain -and (Test-Path $DoneMarker)) {
    Write-Host "All phases already applied (WS01 fully configured). Nothing to do."
}
