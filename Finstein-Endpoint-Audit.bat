@echo off
setlocal EnableExtensions EnableDelayedExpansion
title Finstein Advisory - Endpoint Deep Audit

REM ===================================================================
REM  Finstein Advisory - Windows Endpoint Deep Audit (Win 10 / 11)
REM  Single-file launcher. Runs an embedded PowerShell engine.
REM  Output: <HOSTNAME>.csv and <HOSTNAME>.json next to this file.
REM ===================================================================

echo.
echo  ===============================================================
echo               F I N S T E I N   A D V I S O R Y
echo                Endpoint Deep Audit  ^|  ISO 27001
echo  ===============================================================
echo.

REM ---- Admin detection ----
net session >nul 2>&1
if %errorlevel%==0 (
    set "RUNMODE=Administrator"
    echo   [+] Running as ADMINISTRATOR - full coverage enabled.
) else (
    set "RUNMODE=Standard"
    echo   [!] Running as STANDARD user.
    echo       Recommended: run as Administrator for full coverage
    echo       ^(Defender exclusions, BitLocker, services, USB history,
    echo        other users' profiles, firewall rules^).
    echo.
    echo       [A] Re-launch as Administrator ^(UAC prompt^)
    echo       [C] Continue as standard user ^(partial coverage^)
    echo       [X] Exit
    echo.
    set /p "CHOICE=  Choose A / C / X: "
    if /i "!CHOICE!"=="A" (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
        exit /b
    )
    if /i "!CHOICE!"=="X" exit /b
)

REM ---- Output directory next to this script ----
set "OUTDIR=%~dp0Output"
if not exist "%OUTDIR%" mkdir "%OUTDIR%"

echo.
echo   [*] Collecting... this can take a few minutes on large profiles.
echo.

REM ---- Run embedded PowerShell payload (read from this file) ----
set "RUNMODE=%RUNMODE%"
set "OUTDIR=%OUTDIR%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$m=[char]35+'__PSSTART__'; $f=Get-Content -LiteralPath '%~f0' -Raw; Invoke-Expression $f.Substring($f.IndexOf($m))"

echo.
echo   [+] Done. Reports written to: %OUTDIR%
echo       %COMPUTERNAME%.csv  /  %COMPUTERNAME%.json
echo.
pause
endlocal
exit /b

#__PSSTART__
# ===================== PowerShell payload =====================
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
$OutDir  = $env:OUTDIR; if (-not $OutDir) { $OutDir = "$PSScriptRoot\Output" }
$RunMode = $env:RUNMODE; if (-not $RunMode) { $RunMode = 'Unknown' }
$Host1   = $env:COMPUTERNAME
$Now     = Get-Date
$Findings = New-Object System.Collections.Generic.List[object]

function Add-Finding($cat,$id,$check,$result,$sev,$detail,$rec){
  $Findings.Add([pscustomobject]@{
    Category=$cat; CheckID=$id; Check=$check; Result=$result; Severity=$sev
    Detail=($detail -join " | "); Recommendation=$rec
    Host=$Host1; Collected=$Now.ToString('s')
  })
}
# Result values: Pass / Fail / Review / Info   (Review = analyst confirms; no false Fail)

$users = Get-ChildItem "$env:SystemDrive\Users" -Directory -EA 0 |
         Where-Object { $_.Name -notin 'Public','Default','Default User','All Users' }

# ---------- System / inventory ----------
$ci = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
Add-Finding 'System' 'SYS1' 'Host summary' 'Info' 'Info' @(
  "OS=$($ci.Caption)","Build=$($ci.Version)","Model=$($cs.Manufacturer) $($cs.Model)","RunMode=$RunMode") ''
$build = [int]($ci.Version.Split('.')[2])
if ($ci.Caption -match 'Windows 10' -and $build -le 19045) {
  Add-Finding 'System' 'SYS2' 'Supported OS' 'Review' 'Medium' @("Windows 10 build $build - verify ESU/upgrade plan") 'Upgrade to Win 11 or confirm ESU'
} else { Add-Finding 'System' 'SYS2' 'Supported OS' 'Pass' 'Info' @("$($ci.Caption) $build") '' }

# ---------- Patching ----------
$hf = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
$age = if($hf.InstalledOn){ (New-TimeSpan -Start $hf.InstalledOn -End $Now).Days } else { 9999 }
if ($age -le 35) { Add-Finding 'Patch' 'PATCH1' 'Recent OS update' 'Pass' 'Info' @("Last HotFix $($hf.HotFixID) $age days ago") '' }
else { Add-Finding 'Patch' 'PATCH1' 'Recent OS update' 'Fail' 'High' @("Last update $age days ago") 'Enforce patch SLA' }

# ========== A. Secrets & credentials ==========
$secretPatterns = @(
  'AKIA[0-9A-Z]{16}','(?i)aws_secret_access_key\s*=','ghp_[A-Za-z0-9]{36}','github_pat_[A-Za-z0-9_]{70,}',
  'xox[baprs]-[A-Za-z0-9-]{10,}','sk_live_[A-Za-z0-9]{20,}','AIza[0-9A-Za-z\-_]{35}',
  'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.','-----BEGIN (RSA|OPENSSH|DSA|EC|PGP) PRIVATE KEY-----',
  '(?i)(password|passwd|pwd|secret|api[_-]?key|connectionstring)\s*[:=]\s*\S'
)
$globs = '*.txt','*.env','*.config','*.json','*.xml','*.ini','*.ps1','*.yml','*.yaml','*.cfg','*.properties','*.sql','*.pem','*.key','*.bat','*.cmd','*.sh'
$secretHits = foreach($u in $users){
  Get-ChildItem $u.FullName -Recurse -Include $globs -File -EA 0 |
    Where-Object { $_.Length -lt 2MB -and $_.FullName -notmatch '\\(AppData\\Local\\Microsoft|node_modules|\.vscode|\.git\\)' } |
    ForEach-Object {
      $fp=$_.FullName
      Select-String -Path $fp -Pattern $secretPatterns -List -EA 0 |
        Select-Object -First 1 | ForEach-Object { "$fp : L$($_.LineNumber)" }
    }
}
$secretHits = $secretHits | Select-Object -Unique
if ($secretHits) { Add-Finding 'Secrets' 'A1' 'Hardcoded secrets / keys in files' 'Review' 'High' $secretHits 'Rotate keys; move to vault' }
else { Add-Finding 'Secrets' 'A1' 'Hardcoded secrets / keys in files' 'Pass' 'Info' @('none found') '' }

$credFiles = foreach($u in $users){ @(
  "$($u.FullName)\.aws\credentials","$($u.FullName)\.azure","$($u.FullName)\.config\gcloud",
  "$($u.FullName)\.kube\config","$($u.FullName)\.databrickscfg","$($u.FullName)\.git-credentials","$($u.FullName)\.netrc"
) | Where-Object { Test-Path $_ } }
if ($credFiles) { Add-Finding 'Secrets' 'A2' 'Cloud CLI / git credential files' 'Review' 'High' $credFiles 'Confirm encryption / SSO instead' }
else { Add-Finding 'Secrets' 'A2' 'Cloud CLI / git credential files' 'Pass' 'Info' @('none') '' }

$pshHits = foreach($u in $users){
  $h="$($u.FullName)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
  if(Test-Path $h){ Select-String $h -Pattern '(?i)(password|pwd|secret|token|apikey|-AsPlainText|ConvertTo-SecureString|net user .* /add)' -EA 0 | ForEach-Object { "$h : $($_.Line.Trim())" } }
}
if ($pshHits) { Add-Finding 'Secrets' 'A5' 'Sensitive PowerShell history' 'Review' 'Medium' ($pshHits|Select -First 50) 'Clear history; avoid plaintext secrets' }
else { Add-Finding 'Secrets' 'A5' 'Sensitive PowerShell history' 'Pass' 'Info' @('none') '' }

$pwNamed = foreach($u in $users){ Get-ChildItem $u.FullName -Recurse -File -Include 'password*','pwd*','creds*','secret*','credential*' -EA 0 | Select-Object -Expand FullName }
if ($pwNamed) { Add-Finding 'Secrets' 'A6' 'Password-named files' 'Review' 'Medium' ($pwNamed|Select -First 50) 'Verify contents; remove if secrets' }
else { Add-Finding 'Secrets' 'A6' 'Password-named files' 'Pass' 'Info' @('none') '' }

$cmdkey = (cmdkey /list | Select-String 'Target:') -join ' ; '
if ($cmdkey) { Add-Finding 'Secrets' 'A7' 'Saved credentials (Credential Manager)' 'Review' 'Medium' @($cmdkey) 'Review saved RDP/web creds' }
else { Add-Finding 'Secrets' 'A7' 'Saved credentials (Credential Manager)' 'Pass' 'Info' @('none') '' }

# ========== B. Browsing ==========
$histDbs = Get-ChildItem "$env:SystemDrive\Users\*\AppData\Local\*\*\User Data\*\History" -EA 0 | Select-Object -Expand FullName
if ($histDbs) { Add-Finding 'Browsing' 'B1' 'Browser history present (parse offline vs deny-list)' 'Review' 'Medium' $histDbs 'Run through deny-list analysis' }
else { Add-Finding 'Browsing' 'B1' 'Browser history present' 'Info' 'Info' @('no Chromium history found') '' }

$exts = Get-ChildItem "$env:SystemDrive\Users\*\AppData\Local\*\*\User Data\*\Extensions" -Directory -EA 0 |
        ForEach-Object { Get-ChildItem $_.FullName -Directory -EA 0 } | Select-Object -Expand FullName
if ($exts) { Add-Finding 'Browsing' 'B3' 'Browser extensions installed' 'Review' 'Low' ($exts|Select -First 60) 'Compare vs approved list' }

$hosts = Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -EA 0 | Where-Object { $_ -match '^\s*[0-9]' -and $_ -notmatch '127\.0\.0\.1\s+localhost|::1' }
if ($hosts) { Add-Finding 'Browsing' 'B5' 'Non-default hosts-file entries' 'Review' 'Medium' $hosts 'Confirm legitimacy (possible redirect)' }
else { Add-Finding 'Browsing' 'B5' 'Hosts file' 'Pass' 'Info' @('default') '' }

$pac = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -EA 0).AutoConfigURL
if ($pac) { Add-Finding 'Browsing' 'B5b' 'Proxy auto-config (PAC) set' 'Review' 'Medium' @($pac) 'Confirm corporate PAC' }

# ========== C. Shadow IT / remote access / exfil ==========
$installed = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -EA 0 | Where-Object DisplayName
$remoteRx = 'anydesk|teamviewer|rustdesk|ngrok|ultravnc|tightvnc|realvnc|chrome remote|logmein|splashtop|screenconnect|connectwise|ammyy|supremo'
$rt = $installed | Where-Object { $_.DisplayName -match $remoteRx } | Select-Object -Expand DisplayName
if ($rt) { Add-Finding 'ShadowIT' 'C1' 'Unapproved remote-access tools' 'Review' 'High' $rt 'Remove if unapproved' }
else { Add-Finding 'ShadowIT' 'C1' 'Unapproved remote-access tools' 'Pass' 'Info' @('none') '' }

$usb = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR\*\*' -EA 0 | Select-Object -Expand FriendlyName -Unique
if ($usb) { Add-Finding 'ShadowIT' 'C2' 'USB mass-storage history' 'Review' 'Medium' $usb 'Correlate with DLP policy' }
else { Add-Finding 'ShadowIT' 'C2' 'USB mass-storage history' 'Info' 'Info' @('none recorded') '' }

$arch = foreach($u in $users){ Get-ChildItem $u.FullName -Recurse -Include '*.zip','*.7z','*.rar','*.tar','*.gz' -File -EA 0 | Where-Object { $_.LastWriteTime -gt $Now.AddDays(-30) -and $_.Length -gt 20MB } | ForEach-Object { "$($_.FullName) ($([int]($_.Length/1MB))MB)" } }
if ($arch) { Add-Finding 'ShadowIT' 'C4' 'Recent large archives (possible staging)' 'Review' 'Medium' ($arch|Select -First 40) 'Confirm business purpose' }
else { Add-Finding 'ShadowIT' 'C4' 'Recent large archives' 'Pass' 'Info' @('none') '' }
Add-Finding 'ShadowIT' 'C5' 'Installed software inventory' 'Info' 'Info' (($installed|Select-Object -Expand DisplayName|Sort-Object -Unique)|Select -First 200) 'Compare vs approved list'

# ========== D. Malware / persistence ==========
$run = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce' -EA 0
$runVals = ($run.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) | ForEach-Object { "$($_.Name)=$($_.Value)" }
$runSusp = $runVals | Where-Object { $_ -match '\\Temp\\|\\AppData\\|powershell|mshta|rundll32|cmd /c|wscript|cscript|\.vbs|-enc ' }
if ($runSusp) { Add-Finding 'Malware' 'D1' 'Suspicious Run-key persistence' 'Review' 'High' $runSusp 'Investigate / remove' }
else { Add-Finding 'Malware' 'D1' 'Run-key persistence' 'Pass' 'Info' @('nothing suspicious') '' }

$tasks = Get-ScheduledTask -EA 0 | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object {
  $a = ($_.Actions.Execute -join ';') + ' ' + ($_.Actions.Arguments -join ';')
  if ($a -match 'powershell|cmd|mshta|wscript|cscript|rundll32|\\Temp\\|\\AppData\\|-enc |hidden') { "$($_.TaskPath)$($_.TaskName) :: $a" }
}
if ($tasks) { Add-Finding 'Malware' 'D4' 'Suspicious scheduled tasks' 'Review' 'High' ($tasks|Select -First 40) 'Investigate' }
else { Add-Finding 'Malware' 'D4' 'Scheduled tasks' 'Pass' 'Info' @('nothing suspicious') '' }

$procSusp = Get-CimInstance Win32_Process -EA 0 | Where-Object { $_.ExecutablePath -match '\\AppData\\|\\Temp\\|\\Downloads\\|\\Public\\' } | ForEach-Object { "$($_.Name) [$($_.ProcessId)] $($_.ExecutablePath)" }
if ($procSusp) { Add-Finding 'Malware' 'D2' 'Processes from user-writable paths' 'Review' 'High' $procSusp 'Validate binaries' }
else { Add-Finding 'Malware' 'D2' 'Processes from user-writable paths' 'Pass' 'Info' @('none') '' }

$mp = Get-MpComputerStatus -EA 0
if ($mp) {
  $r = if($mp.RealTimeProtectionEnabled -and $mp.IsTamperProtected){'Pass'}else{'Fail'}
  $sv = if($r -eq 'Pass'){'Info'}else{'High'}
  Add-Finding 'Malware' 'D3' 'Defender health' $r $sv @("RTP=$($mp.RealTimeProtectionEnabled)","Tamper=$($mp.IsTamperProtected)","SigsAge=$((New-TimeSpan -Start $mp.AntivirusSignatureLastUpdated -End $Now).Days)d") 'Enable RTP + Tamper Protection'
  $excl = (Get-MpPreference -EA 0).ExclusionPath
  if ($excl) { Add-Finding 'Malware' 'D3b' 'Defender exclusions' 'Review' 'Medium' $excl 'Confirm each exclusion is justified' }
  $det = Get-MpThreatDetection -EA 0 | ForEach-Object { "$($_.InitialDetectionTime) $($_.Resources)" }
  if ($det) { Add-Finding 'Malware' 'D3c' 'Defender detection history' 'Review' 'High' ($det|Select -First 30) 'Review remediation' }
} else { Add-Finding 'Malware' 'D3' 'Defender health' 'Review' 'Medium' @('Get-MpComputerStatus unavailable (3rd-party AV?)') 'Verify AV manually' }

# ========== E. Accounts / access ==========
$admins = (net localgroup administrators | Select-Object -Skip 6) | Where-Object { $_ -and $_ -notmatch 'completed successfully' }
Add-Finding 'Access' 'E1' 'Local Administrators members' 'Review' 'Medium' $admins 'Only approved admins / LAPS'
$guest = Get-LocalUser -Name 'Guest' -EA 0
if ($guest -and $guest.Enabled) { Add-Finding 'Access' 'E2' 'Guest account enabled' 'Fail' 'High' @('Guest enabled') 'Disable Guest' }
else { Add-Finding 'Access' 'E2' 'Guest account' 'Pass' 'Info' @('disabled') '' }

$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -EA 0
if ($bl) {
  $r = if($bl.ProtectionStatus -eq 'On'){'Pass'}else{'Fail'}
  Add-Finding 'Access' 'E3' 'BitLocker on system drive' $r (@{Pass='Info'}[$r]) @("Status=$($bl.VolumeStatus)","Protection=$($bl.ProtectionStatus)") 'Enable + escrow key'
} else { Add-Finding 'Access' 'E3' 'BitLocker' 'Review' 'High' @('not detected - needs admin/live check') 'Verify encryption' }

# ---------- Hardening ----------
$smb1 = (Get-SmbServerConfiguration -EA 0).EnableSMB1Protocol
if ($smb1 -eq $true) { Add-Finding 'Hardening' 'H1' 'SMBv1 enabled' 'Fail' 'High' @('SMB1 on') 'Disable SMBv1' }
elseif ($smb1 -eq $false) { Add-Finding 'Hardening' 'H1' 'SMBv1' 'Pass' 'Info' @('disabled') '' }
$fw = Get-NetFirewallProfile -EA 0 | Where-Object { -not $_.Enabled } | Select-Object -Expand Name
if ($fw) { Add-Finding 'Hardening' 'H2' 'Firewall profile disabled' 'Fail' 'High' $fw 'Enable all profiles' }
else { Add-Finding 'Hardening' 'H2' 'Firewall profiles' 'Pass' 'Info' @('all enabled') '' }

# ---------- Export: <HOSTNAME>.csv + .json ----------
$csv  = Join-Path $OutDir "$Host1.csv"
$json = Join-Path $OutDir "$Host1.json"
$Findings | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
$summary = $Findings | Group-Object Result | ForEach-Object { @{ $_.Name = $_.Count } }
[pscustomobject]@{
  metadata = [pscustomobject]@{
    hostname=$Host1; collected=$Now.ToString('s'); runMode=$RunMode
    os=$ci.Caption; build=$ci.Version; model="$($cs.Manufacturer) $($cs.Model)"
    totalChecks=$Findings.Count
  }
  summary  = $summary
  findings = $Findings
} | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $json -Encoding UTF8

Write-Host "   [+] $($Findings.Count) checks written."
Write-Host "       $csv"
Write-Host "       $json"
