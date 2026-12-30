# =====================================================================
#  CONSOLIDATED WINDOWS SERVER 2022 BASE-IMAGE SETUP
#  ONE golden Windows Server 2022 (Standard Evaluation, Desktop
#  Experience) image that progresses through every state the course
#  needs: file-server target (M03) -> domain controller (M04) ->
#  system-hacking-ready DC (M06). legacy/vuln scan targets in M05 are
#  the Ubuntu legacy01 box; this DC simply stays reachable for M03/M05
#  scanning while it exists.
#
#  The script is PHASE-AWARE. Because promotion requires reboots, run it
#  again after each restart; it detects where it is and does the next
#  phase:
#      Phase 1  fresh server      -> base config, rename TB-FILES01, reboot
#      Phase 2  TB-FILES01        -> promote to DC (tealbrook.lab), reboot
#      Phase 3  domain controller -> M04 domain content + M06 hardening gaps
#
#  Run each time in an elevated PowerShell:
#      Set-ExecutionPolicy -Scope Process Bypass -Force
#      .\setup_winserver.ps1
#
#  Static IP 10.10.30.30/24 (set it in the VM, or uncomment the block
#  below). SAFETY: deliberately weak settings on an isolated lab network.
# =====================================================================

$ErrorActionPreference = "Stop"
$MarkerDir  = "C:\LabState"
$DoneMarker = "$MarkerDir\winserver_phase3_done.txt"
New-Item -ItemType Directory -Path $MarkerDir -Force | Out-Null

function Test-IsDC {
    # DomainRole 4 = backup DC, 5 = primary DC
    (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4
}

# ---------- Optional static IP (uncomment + set the interface alias) ----------
# New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 10.10.30.30 -PrefixLength 24 -DefaultGateway 10.10.30.1
# Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 10.10.30.1

# =====================================================================
#  PHASE 1 — base file/web server (Module 03), then rename + reboot
# =====================================================================
if (-not (Test-IsDC) -and $env:COMPUTERNAME -ne "TB-FILES01") {
    Write-Host "=== Phase 1: base server config (Module 03) ==="

    Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private

    New-NetFirewallRule -DisplayName "LAB - Allow ICMPv4 Echo" -Protocol ICMPv4 -IcmpType 8 `
        -Direction Inbound -Action Allow -Profile Any | Out-Null

    Enable-NetFirewallRule -DisplayGroup "File and Printer Sharing"
    New-Item -ItemType Directory -Path "C:\Shares\Public" -Force | Out-Null
    Set-Content -Path "C:\Shares\Public\readme.txt" -Value "Tealbrook public share. Do not store confidential files here."
    if (-not (Get-SmbShare -Name "Public" -ErrorAction SilentlyContinue)) {
        New-SmbShare -Name "Public" -Path "C:\Shares\Public" -ReadAccess "Everyone" | Out-Null
    }

    Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 0
    Enable-NetFirewallRule -DisplayGroup "Remote Desktop"

    Install-WindowsFeature -Name Web-Server -IncludeManagementTools | Out-Null
    Set-Content -Path "C:\inetpub\wwwroot\iisstart.htm" -Value "<html><body><h1>TB-FILES01</h1><p>Tealbrook file and print server.</p></body></html>"

    Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null

    Rename-Computer -NewName "TB-FILES01" -Force
    Write-Host "Phase 1 done. Restarting to apply name TB-FILES01, then re-run this script for Phase 2..."
    Restart-Computer -Force
    return
}

# =====================================================================
#  PHASE 2 — promote to a domain controller (Module 04), then reboot
# =====================================================================
if (-not (Test-IsDC) -and $env:COMPUTERNAME -eq "TB-FILES01") {
    Write-Host "=== Phase 2: promote TB-FILES01 to DC for tealbrook.lab (Module 04) ==="

    $if = (Get-NetAdapter | Where-Object Status -eq "Up" | Select-Object -First 1).Name
    Set-DnsClientServerAddress -InterfaceAlias $if -ServerAddresses 127.0.0.1

    Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools | Out-Null
    $dsrm = ConvertTo-SecureString "Dsrm#Lab2025!" -AsPlainText -Force

    Write-Host "Promoting... the server reboots automatically. Re-run this script after it comes back for Phase 3."
    Install-ADDSForest `
        -DomainName "tealbrook.lab" `
        -DomainNetbiosName "TEALBROOK" `
        -InstallDns `
        -SafeModeAdministratorPassword $dsrm `
        -NoRebootOnCompletion:$false `
        -Force
    return
}

# =====================================================================
#  PHASE 3 — domain content (Module 04) + system-hacking gaps (Module 06)
# =====================================================================
if (Test-IsDC -and -not (Test-Path $DoneMarker)) {
    Write-Host "=== Phase 3: domain content (M04) + hardening gaps (M06) ==="
    Import-Module ActiveDirectory
    $base = "DC=tealbrook,DC=lab"
    function P($s) { ConvertTo-SecureString $s -AsPlainText -Force }

    # ---------- Module 04: OUs ----------
    foreach ($ou in "Staff","Service Accounts","Former Staff","Contractors") {
        if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$ou'" -ErrorAction SilentlyContinue)) {
            New-ADOrganizationalUnit -Name $ou -Path $base -ProtectedFromAccidentalDeletion $false
        }
    }

    # ---------- Module 04: Users ----------
    $staff = @(
      @{Sam="anika.rao";      Given="Anika";  Sur="Rao";     Title="Chief Executive Officer"; Dept="Management"},
      @{Sam="deepak.nair";    Given="Deepak"; Sur="Nair";    Title="Head of Finance";        Dept="Finance"},
      @{Sam="kunal.shah";     Given="Kunal";  Sur="Shah";    Title="IT Manager";             Dept="IT"},
      @{Sam="leela.thomas";   Given="Leela";  Sur="Thomas";  Title="HR Lead";                Dept="HR"},
      @{Sam="farhan.qureshi"; Given="Farhan"; Sur="Qureshi"; Title="Network Engineer";       Dept="IT"}
    )
    foreach ($u in $staff) {
      if (-not (Get-ADUser -Filter "SamAccountName -eq '$($u.Sam)'" -ErrorAction SilentlyContinue)) {
        New-ADUser -Name "$($u.Given) $($u.Sur)" -GivenName $u.Given -Surname $u.Sur `
          -SamAccountName $u.Sam -UserPrincipalName "$($u.Sam)@tealbrook.lab" `
          -Title $u.Title -Department $u.Dept -EmailAddress "$($u.Sam)@tealbrook.lab" `
          -Path "OU=Staff,$base" -AccountPassword (P "Tealbrook#Staff2025") -Enabled $true
      }
    }
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc_backup'" -ErrorAction SilentlyContinue)) {
      New-ADUser -Name "svc_backup" -SamAccountName "svc_backup" -UserPrincipalName "svc_backup@tealbrook.lab" `
        -Description "Backup service account - pwd Backup#2025! (do not change, used by app01 sync)" `
        -Path "OU=Service Accounts,$base" -AccountPassword (P "Backup#2025!") -Enabled $true `
        -PasswordNeverExpires $true
    }
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'rahul.verma'" -ErrorAction SilentlyContinue)) {
      New-ADUser -Name "Rahul Verma" -GivenName "Rahul" -Surname "Verma" -SamAccountName "rahul.verma" `
        -UserPrincipalName "rahul.verma@tealbrook.lab" -Title "Network Administrator (left 2021)" -Department "IT" `
        -Path "OU=Former Staff,$base" -AccountPassword (P "OldStaff#2021x") -Enabled $false
    }
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'bf.tester'" -ErrorAction SilentlyContinue)) {
      New-ADUser -Name "Bluefinch Tester" -SamAccountName "bf.tester" -UserPrincipalName "bf.tester@tealbrook.lab" `
        -Description "Bluefinch Security - authorised test account" `
        -Path "OU=Contractors,$base" -AccountPassword (P "Bluefinch@2025") -Enabled $true -PasswordNeverExpires $true
    }

    # ---------- Module 04: Groups ----------
    foreach ($g in "IT-Admins","Finance","HR") {
      if (-not (Get-ADGroup -Filter "Name -eq '$g'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name $g -GroupScope Global -GroupCategory Security -Path "OU=Staff,$base"
      }
    }
    Add-ADGroupMember -Identity "IT-Admins" -Members "kunal.shah","farhan.qureshi","svc_backup"
    Add-ADGroupMember -Identity "Finance"   -Members "deepak.nair"
    Add-ADGroupMember -Identity "HR"        -Members "leela.thomas"
    Add-ADGroupMember -Identity "Domain Admins" -Members "kunal.shah"

    # ---------- Module 04: weak password/lockout policy ----------
    Set-ADDefaultDomainPasswordPolicy -Identity "tealbrook.lab" `
      -MinPasswordLength 7 -LockoutThreshold 0 -ComplexityEnabled $true `
      -MaxPasswordAge (New-TimeSpan -Days 90) -PasswordHistoryCount 3

    # ---------- Module 04: file shares ----------
    New-Item -ItemType Directory -Path "C:\Shares\Public" -Force | Out-Null
    if (-not (Get-SmbShare -Name "Public" -ErrorAction SilentlyContinue)) {
      New-SmbShare -Name "Public" -Path "C:\Shares\Public" -ReadAccess "Everyone" | Out-Null
    }
    New-Item -ItemType Directory -Path "C:\Shares\Finance" -Force | Out-Null
    Set-Content -Path "C:\Shares\Finance\q3_budget.txt" -Value "Q3 budget draft - confidential."
    if (-not (Get-SmbShare -Name "Finance" -ErrorAction SilentlyContinue)) {
      New-SmbShare -Name "Finance" -Path "C:\Shares\Finance" -FullAccess "TEALBROOK\Finance","TEALBROOK\Domain Admins" | Out-Null
    }
    $acl = Get-Acl "C:\Shares\Finance"
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($id in "TEALBROOK\Finance","TEALBROOK\Domain Admins","NT AUTHORITY\SYSTEM") {
      $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id,"FullControl","ContainerInherit,ObjectInherit","None","Allow")))
    }
    Set-Acl "C:\Shares\Finance" $acl

    New-Item -ItemType Directory -Path "C:\Shares\IT" -Force | Out-Null
    Set-Content -Path "C:\Shares\IT\it_notes.txt" -Value @"
IT notes - Kunal
- app01 (10.10.30.10) nightly backups are exported over NFS. Check the export list on app01.
- SNMP on app01 no longer uses 'public'. New community is on the monitoring wiki.
- FLAG{hidden_shares_are_not_hidden}
"@
    if (-not (Get-SmbShare -Name "IT$" -ErrorAction SilentlyContinue)) {
      New-SmbShare -Name "IT$" -Path "C:\Shares\IT" -FullAccess "TEALBROOK\IT-Admins" -ReadAccess "TEALBROOK\Domain Users" | Out-Null
    }

    # ---------- Module 06: Kerberoastable + Domain Admin service account ----------
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc_sql'" -EA SilentlyContinue)) {
      New-ADUser -Name "svc_sql" -SamAccountName "svc_sql" `
        -UserPrincipalName "svc_sql@tealbrook.lab" `
        -Description "SQL service account for the TealTrack app" `
        -Path "OU=Service Accounts,$base" `
        -AccountPassword (P "Summer2024") -Enabled $true -PasswordNeverExpires $true
    }
    setspn -S MSSQLSvc/app01.tealbrook.lab:1433 svc_sql 2>$null
    Add-ADGroupMember -Identity "Domain Admins" -Members "svc_sql"

    # ---------- Module 06: AS-REP roastable account ----------
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'j.old'" -EA SilentlyContinue)) {
      New-ADUser -Name "Jaya Old" -GivenName "Jaya" -Surname "Old" -SamAccountName "j.old" `
        -UserPrincipalName "j.old@tealbrook.lab" -Title "Contractor (legacy app)" `
        -Path "OU=Contractors,$base" `
        -AccountPassword (P "Password1") -Enabled $true -PasswordNeverExpires $true
    }
    Set-ADAccountControl -Identity "j.old" -DoesNotRequirePreAuth $true

    # ---------- Module 06: crackable normal user (LLMNR -> crack) ----------
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'p.sharma'" -EA SilentlyContinue)) {
      New-ADUser -Name "Priya Sharma" -GivenName "Priya" -Surname "Sharma" -SamAccountName "p.sharma" `
        -UserPrincipalName "p.sharma@tealbrook.lab" -Title "Logistics Coordinator" -Department "Operations" `
        -Path "OU=Staff,$base" `
        -AccountPassword (P "Welcome@123") -Enabled $true
    }
    if (-not (Get-ADGroup -Filter "Name -eq 'Helpdesk'" -EA SilentlyContinue)) {
      New-ADGroup -Name "Helpdesk" -GroupScope Global -GroupCategory Security -Path "OU=Staff,$base"
    }
    Add-ADGroupMember -Identity "Helpdesk" -Members "p.sharma"

    Set-ADDefaultDomainPasswordPolicy -Identity "tealbrook.lab" `
      -MinPasswordLength 7 -LockoutThreshold 0 -ComplexityEnabled $true

    # ---------- Module 06: SMB signing not required (enables relay) ----------
    Set-SmbServerConfiguration -RequireSecuritySignature $false -EnableSecuritySignature $true -Force

    # ---------- Module 06: keep LLMNR on ----------
    $reg = "HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient"
    if (Test-Path $reg) { Remove-ItemProperty -Path $reg -Name "EnableMulticast" -EA SilentlyContinue }

    # ---------- Module 06: Domain-Admin-only flag ----------
    New-Item -ItemType Directory -Path "C:\DA-Only" -Force | Out-Null
    Set-Content -Path "C:\DA-Only\flag_dc.txt" -Value "FLAG{domain_admin_via_overprivileged_service_account}"
    $acl = Get-Acl "C:\DA-Only"
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($id in "TEALBROOK\Domain Admins","NT AUTHORITY\SYSTEM") {
      $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id,"FullControl","ContainerInherit,ObjectInherit","None","Allow")))
    }
    Set-Acl "C:\DA-Only" $acl

    Set-Content -Path $DoneMarker -Value (Get-Date)
    Write-Host "Phase 3 done. DC content (M04) + system-hacking gaps (M06) in place. Snapshot the VM now."
    return
}

if (Test-IsDC -and (Test-Path $DoneMarker)) {
    Write-Host "All phases already applied (TB-FILES01 is a fully configured DC). Nothing to do."
}
