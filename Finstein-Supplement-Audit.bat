@echo off
setlocal EnableExtensions
title Finstein Advisory - Browser, DLP & Policy Supplement

REM ===================================================================
REM  Finstein Advisory - Supplementary endpoint audit (fast)
REM  Combines browser/DLP + policy/hardening checks missed by the
REM  main scan. No filesystem sweep, so it runs in seconds.
REM  Runs as current user; admin-only items -> "Skipped".
REM  Output: Output\<HOSTNAME>_supplement.csv / .json / _domains.csv
REM ===================================================================

echo.
echo  ===============================================================
echo               F I N S T E I N   A D V I S O R Y
echo       Browser, DLP ^& Policy Supplement  ^|  ISO 27001
echo  ===============================================================
echo.
echo   [i] Browser history/downloads/extensions/unapproved browsers +
echo       USB/cloud-sync/screen-lock/RDP/Wi-Fi/audit/patch/encryption.
echo       Fast - browser & registry only. Admin adds USB-policy,
echo       audit and encryption checks (else marked Skipped).
echo.

set "OUTDIR=%~dp0Output"
if not exist "%OUTDIR%" mkdir "%OUTDIR%"
set "OUTDIR=%OUTDIR%"

echo   [*] Collecting...
echo.

powershell -NoProfile -ExecutionPolicy Bypass -Command "$m=[char]35+'__PSSTART__'; $f=Get-Content -LiteralPath '%~f0' -Raw; Invoke-Expression $f.Substring($f.IndexOf($m))"

echo.
echo   [+] Done. Reports written to: %OUTDIR%
echo       %COMPUTERNAME%_supplement.csv  /  .json  /  _domains.csv
echo.
pause
endlocal
exit /b

#__PSSTART__
# ===================== PowerShell payload =====================
$ErrorActionPreference='SilentlyContinue'; $ProgressPreference='SilentlyContinue'
$OutDir=$env:OUTDIR; if(-not $OutDir){$OutDir="$PSScriptRoot\Output"}
$Host1=$env:COMPUTERNAME; $Now=Get-Date
$IsAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$Findings=New-Object System.Collections.Generic.List[object]
function Add-Finding($cat,$id,$check,$result,$sev,$detail,$rec){
  $Findings.Add([pscustomobject]@{Category=$cat;CheckID=$id;Check=$check;Result=$result;Severity=$sev;
    Detail=($detail -join " | ");Recommendation=$rec;Host=$Host1;Collected=$Now.ToString('s')})
}

# =========================================================================
#  SYNERGECH POLICY (edit here)
# =========================================================================
$ApprovedBrowsers   = 'chrome','edge','firefox'
$UnapprovedBrowsers = @{ 'Brave'='brave'; 'Opera'='opera'; 'Opera GX'='opera gx'; 'Vivaldi'='vivaldi';
  'Tor Browser'='tor'; 'Chromium'='chromium'; 'Yandex'='yandex'; 'Maxthon'='maxthon';
  'Waterfox'='waterfox'; 'Pale Moon'='palemoon'; 'DuckDuckGo'='duckduckgo'; 'Epic'='epic privacy' }
$BlockedCloud = 'drive.google.com','terabox.com','1024terabox','4funbox','momerybox','wetransfer.com',
  'mega.nz','mega.io','dropbox.com','mediafire.com','gofile.io','anonfiles','send-anywhere','sendgb','filemail'
$PersonalMail = 'mail.google.com/mail','accounts.google.com/signin','outlook.live.com','mail.yahoo.com',
  'mail.proton.me','protonmail','mail.zoho.com','rediffmail','mail.aol.com'
$DenyList = 'warez','crack','keygen','nulled','piratebay','thepiratebay','1337x','rarbg','torrentz','kickass',
  'hackforums','pastebin.com/raw','anonymouse','hidemyass','proxysite','kproxy','freeproxy','betting','casino',
  'pornhub','xvideos','xnxx'   # starter list - extend for the engagement
$RiskyExt = '\.(exe|msi|scr|bat|ps1|vbs|js|iso|img|jar|apk)(\?|$)'

$installed=Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -EA 0 | Where-Object DisplayName

# =========================================================================
#  helpers
# =========================================================================
function Get-UrlsFromDb($path){
  try{
    $tmp=Join-Path $env:TEMP ('fb_'+[guid]::NewGuid().ToString('N')+'.tmp')
    Copy-Item -LiteralPath $path -Destination $tmp -Force
    $bytes=[IO.File]::ReadAllBytes($tmp); Remove-Item $tmp -Force
    $txt=[Text.Encoding]::GetEncoding('ISO-8859-1').GetString($bytes)
    ([regex]::Matches($txt,'https?://[^\s"''<>\\\)\(\]\[]{4,400}')) | ForEach-Object { $_.Value.TrimEnd('.',',',';') }
  }catch{}
}
function Resolve-ExtName($manifest){
  try{
    $j=Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    $n=$j.name
    if($n -like '__MSG_*'){
      $key=$n.Trim('_').Substring(4); $loc=$j.default_locale; if(-not $loc){$loc='en'}
      $dir=Split-Path $manifest; $msg=Join-Path $dir "_locales\$loc\messages.json"
      if(-not (Test-Path $msg)){ $msg=(Get-ChildItem (Join-Path $dir '_locales') -Recurse -Filter messages.json | Select-Object -First 1).FullName }
      if($msg -and (Test-Path $msg)){ $mj=Get-Content $msg -Raw | ConvertFrom-Json; $n=($mj.$key.message); if(-not $n){$n=$j.name} }
    }
    "$n (v$($j.version))"
  }catch{ 'name-unresolved' }
}
$chromiumRoots=@(
  @{B='Chrome';P="$env:SystemDrive\Users\*\AppData\Local\Google\Chrome\User Data"},
  @{B='Edge';  P="$env:SystemDrive\Users\*\AppData\Local\Microsoft\Edge\User Data"}
)

# =========================================================================
#  SECTION 1 - BROWSER / DLP
# =========================================================================
$allUrls=New-Object System.Collections.Generic.List[string]
foreach($r in $chromiumRoots){
  Get-ChildItem $r.P -Directory -EA 0 | ForEach-Object {
    Get-ChildItem $_.FullName -Directory -EA 0 | Where-Object { Test-Path (Join-Path $_.FullName 'History') } | ForEach-Object {
      (Get-UrlsFromDb (Join-Path $_.FullName 'History')) | ForEach-Object { $allUrls.Add($_) }
    }
  }
}
Get-ChildItem "$env:SystemDrive\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite" -EA 0 | ForEach-Object {
  (Get-UrlsFromDb $_.FullName) | ForEach-Object { $allUrls.Add($_) }
}
$uniqUrls=$allUrls | Select-Object -Unique
$domains=$uniqUrls | ForEach-Object { try{ ([uri]$_).Host }catch{} } | Where-Object {$_} | Sort-Object -Unique
function Hit($list){ $uniqUrls | Where-Object { $u=$_.ToLower(); $list | Where-Object { $u -like "*$_*" } } | Select-Object -Unique }
$denyHits=Hit $DenyList; $cloudHits=Hit $BlockedCloud; $mailHits=Hit $PersonalMail
$dlHits=$uniqUrls | Where-Object { $_ -match $RiskyExt } | Select-Object -Unique

if($uniqUrls.Count){ Add-Finding 'Browsing' 'BH0' 'Browser history collected' 'Info' 'Info' @("$($uniqUrls.Count) unique URLs / $($domains.Count) domains") 'See *_domains.csv' }
else { Add-Finding 'Browsing' 'BH0' 'Browser history collected' 'Info' 'Info' @('no history readable') '' }
if($denyHits){ Add-Finding 'Browsing' 'BH1' 'Risky/deny-list sites visited' 'Review' 'High' ($denyHits|Select -First 60) 'Investigate' }
else { Add-Finding 'Browsing' 'BH1' 'Risky/deny-list sites visited' 'Pass' 'Info' @('none matched starter deny-list') 'Extend deny-list' }
if($cloudHits){ Add-Finding 'DLP' 'BH2' 'Blocked cloud-storage visited (Drive/Terabox/etc.)' 'Review' 'High' ($cloudHits|Select -First 60) 'DLP should block; confirm upload' }
else { Add-Finding 'DLP' 'BH2' 'Blocked cloud-storage visited' 'Pass' 'Info' @('none') '' }
if($mailHits){ Add-Finding 'DLP' 'BH3' 'Personal webmail accessed' 'Review' 'Medium' ($mailHits|Select -First 40) 'Personal mail restricted per policy' }
else { Add-Finding 'DLP' 'BH3' 'Personal webmail accessed' 'Pass' 'Info' @('none') '' }
if($dlHits){ Add-Finding 'Browsing' 'BH4' 'Risky file downloads in history' 'Review' 'Medium' ($dlHits|Select -First 60) 'Validate source & file' }
else { Add-Finding 'Browsing' 'BH4' 'Risky file downloads' 'Pass' 'Info' @('none') '' }

$extFindings=@()
foreach($r in $chromiumRoots){
  Get-ChildItem $r.P -Directory -EA 0 | ForEach-Object {
    Get-ChildItem $_.FullName -Directory -EA 0 | ForEach-Object {
      $extDir=Join-Path $_.FullName 'Extensions'
      if(Test-Path $extDir){
        Get-ChildItem $extDir -Directory -EA 0 | ForEach-Object {
          $id=$_.Name; $mani=Get-ChildItem $_.FullName -Recurse -Filter manifest.json -EA 0 | Select-Object -First 1
          if($mani){ $extFindings += "$($r.B): $id => $(Resolve-ExtName $mani.FullName)" }
        }
      }
    }
  }
}
Get-ChildItem "$env:SystemDrive\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\extensions.json" -EA 0 | ForEach-Object {
  try{ (Get-Content $_.FullName -Raw|ConvertFrom-Json).addons | Where-Object {$_.type -eq 'extension'} |
       ForEach-Object { $extFindings += "Firefox: $($_.defaultLocale.name) (v$($_.version))" } }catch{}
}
$extFindings=$extFindings|Select-Object -Unique
if($extFindings){ Add-Finding 'Browsing' 'BE1' 'Installed browser extensions (named)' 'Review' 'Low' ($extFindings|Select -First 100) 'Compare vs permitted list; extensions need approval' }
else { Add-Finding 'Browsing' 'BE1' 'Installed browser extensions' 'Info' 'Info' @('none found') '' }

$found=@()
foreach($k in $UnapprovedBrowsers.Keys){ if($installed | Where-Object { $_.DisplayName -match [regex]::Escape($UnapprovedBrowsers[$k]) }){ $found += $k } }
$portable=Get-ChildItem "$env:SystemDrive\Users\*\AppData\Local\*\Application\*.exe","$env:SystemDrive\Users\*\Downloads\*.exe" -EA 0 |
  Where-Object { $_.Name -match '(?i)brave|opera|vivaldi|tor|chromium|yandex|waterfox|palemoon' } | Select-Object -Expand FullName -Unique
if($found -or $portable){ Add-Finding 'Policy' 'BB1' 'Unapproved browser present (policy: Chrome/Edge/Firefox only)' 'Fail' 'High' (@($found)+@($portable)) 'Remove / monitoring blind spot' }
else { Add-Finding 'Policy' 'BB1' 'Only approved browsers present' 'Pass' 'Info' @('Chrome/Edge/Firefox only') '' }

$pwd=@()
foreach($r in $chromiumRoots){
  Get-ChildItem $r.P -Directory -EA 0 | ForEach-Object {
    Get-ChildItem $_.FullName -Directory -EA 0 | ForEach-Object {
      $lf=Join-Path $_.FullName 'Login Data'
      if(Test-Path $lf){ $pwd += "$($r.B)\$($_.Name): Login Data present ($([int]((Get-Item $lf).Length/1KB))KB)" }
    }
  }
}
if($pwd){ Add-Finding 'Browsing' 'BP1' 'Browser saved-password store present' 'Review' 'Medium' $pwd 'Prefer SSO; block browser password save' }

# =========================================================================
#  SECTION 2 - POLICY / HARDENING
# =========================================================================
$usbStart=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' -EA 0).Start
$denyAll=(Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' -EA 0).Deny_All
if($usbStart -eq 4){ Add-Finding 'DLP' 'P1' 'USB mass-storage blocked (USBSTOR disabled)' 'Pass' 'Info' @("USBSTOR Start=4; Deny_All=$denyAll") '' }
elseif($usbStart -eq 3){ Add-Finding 'DLP' 'P1' 'USB mass-storage NOT blocked at driver level' 'Review' 'High' @("USBSTOR Start=3; Deny_All=$denyAll") 'Policy: USB blocked unless serial registered' }
else { Add-Finding 'DLP' 'P1' 'USB storage policy state' 'Review' 'Medium' @("USBSTOR Start=$usbStart; Deny_All=$denyAll") 'Confirm via Intune/Purview' }

$syncRx='dropbox|google drive|googledrivefs|backup and sync|mega(sync| )|pcloud|box sync|box drive|icloud|sync\.com|tresorit|nextcloud|owncloud|terabox'
$sync=$installed | Where-Object { $_.DisplayName -match $syncRx } | Select-Object -Expand DisplayName -Unique
$syncProc=Get-Process -EA 0 | Where-Object { $_.ProcessName -match 'Dropbox|GoogleDrive|MEGA|pcloud|Box|iCloud' } | Select-Object -Expand ProcessName -Unique
if($sync -or $syncProc){ Add-Finding 'DLP' 'P2' 'Personal cloud-sync client present' 'Review' 'High' (@($sync)+@($syncProc)|Select -Unique) 'Policy blocks Drive/Terabox' }
else { Add-Finding 'DLP' 'P2' 'Personal cloud-sync clients' 'Pass' 'Info' @('none (OneDrive/SharePoint allowed)') '' }

$ss=Get-ItemProperty 'HKCU:\Control Panel\Desktop' -EA 0
$inact=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -EA 0).InactivityTimeoutSecs
$okLock=($inact -gt 0 -and $inact -le 900) -or ($ss.ScreenSaveActive -eq '1' -and $ss.ScreenSaverIsSecure -eq '1' -and [int]$ss.ScreenSaveTimeOut -le 900 -and [int]$ss.ScreenSaveTimeOut -gt 0)
if($okLock){ Add-Finding 'Hardening' 'P3' 'Screen lock / inactivity enforced (<=15m)' 'Pass' 'Info' @("InactivityTimeoutSecs=$inact; SaverSecure=$($ss.ScreenSaverIsSecure); Timeout=$($ss.ScreenSaveTimeOut)") '' }
else { Add-Finding 'Hardening' 'P3' 'Screen lock / inactivity' 'Review' 'Medium' @("InactivityTimeoutSecs=$inact; SaverActive=$($ss.ScreenSaveActive); SaverSecure=$($ss.ScreenSaverIsSecure); Timeout=$($ss.ScreenSaveTimeOut)") 'Enforce auto-lock <=10-15 min' }

$denyTS=(Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -EA 0).fDenyTSConnections
$rdpListen=Get-NetTCPConnection -LocalPort 3389 -State Listen -EA 0
if($denyTS -eq 0 -or $rdpListen){ Add-Finding 'Hardening' 'P4' 'Inbound RDP enabled on endpoint' 'Review' 'High' @("fDenyTSConnections=$denyTS; Listener3389=$([bool]$rdpListen)") 'Disable RDP unless required' }
else { Add-Finding 'Hardening' 'P4' 'Inbound RDP' 'Pass' 'Info' @("disabled (fDenyTSConnections=$denyTS)") '' }

$wifi=(netsh wlan show profiles) 2>$null | Select-String 'All User Profile' | ForEach-Object { ($_ -split ':',2)[1].Trim() }
if($wifi){ Add-Finding 'Network' 'P5' 'Saved Wi-Fi profiles' 'Review' 'Low' ($wifi|Select -First 60) 'Confirm corporate SSIDs; remove unknown/open' }
else { Add-Finding 'Network' 'P5' 'Saved Wi-Fi profiles' 'Info' 'Info' @('none / wlan svc off') '' }

$sbl=(Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -EA 0).EnableScriptBlockLogging
if($sbl -eq 1){ Add-Finding 'Logging' 'P6a' 'PowerShell script-block logging' 'Pass' 'Info' @('enabled') '' }
else { Add-Finding 'Logging' 'P6a' 'PowerShell script-block logging' 'Review' 'Medium' @("disabled/unset ($sbl)") 'Enable via Intune (SIEM source)' }
$sysmon=Get-Service -EA 0 | Where-Object { $_.Name -match 'Sysmon' }
if($sysmon){ Add-Finding 'Logging' 'P6b' 'Sysmon installed' 'Pass' 'Info' @("$($sysmon.Name)=$($sysmon.Status)") '' }
else { Add-Finding 'Logging' 'P6b' 'Sysmon installed' 'Review' 'Low' @('not present') 'Install if required by SOC' }
if($IsAdmin){ $pc=(auditpol /get /subcategory:"Process Creation") 2>$null | Select-String 'Process Creation'
  Add-Finding 'Logging' 'P6c' 'Audit Process Creation (4688)' 'Review' 'Medium' @("$($pc -join ' ')") 'Ensure Success auditing + cmdline' }
else { Add-Finding 'Logging' 'P6c' 'Audit Process Creation (4688)' 'Skipped' 'Info' @('needs admin') 'Re-run as admin' }

$want='Google Chrome','Microsoft Edge','Mozilla Firefox','Zoom','Adobe Acrobat','Adobe Acrobat Reader','Java','7-Zip','Notepad++','VLC','WinRAR','TeamViewer','AnyDesk','Node.js','Python','Git'
$ver=foreach($w in $want){ $installed | Where-Object { $_.DisplayName -like "*$w*" } | Select-Object -First 1 | ForEach-Object { "$($_.DisplayName) = $($_.DisplayVersion)" } }
Add-Finding 'Patch' 'P7' 'Third-party app versions (compare vs latest)' 'Info' 'Info' ($ver|Select -Unique) 'Third-party patching not via Intune - verify currency'

$os=Get-CimInstance Win32_OperatingSystem; $isHome=$os.Caption -match 'Home'
if($IsAdmin){
  $bl=Get-BitLockerVolume -MountPoint $env:SystemDrive -EA 0
  if($bl){ $r=if($bl.ProtectionStatus -eq 'On'){'Pass'}else{'Fail'}; Add-Finding 'Access' 'P8' 'Drive encryption (BitLocker)' $r (@{Pass='Info'}[$r]) @("Protection=$($bl.ProtectionStatus); Method=$($bl.EncryptionMethod); Home=$isHome") 'Enable + escrow key' }
  else { Add-Finding 'Access' 'P8' 'Drive encryption' 'Review' 'High' @("no BitLocker volume; HomeEdition=$isHome") 'Verify Device Encryption / upgrade to Pro' }
} else { $r=if($isHome){'Review'}else{'Skipped'}; Add-Finding 'Access' 'P8' 'Drive encryption' $r (@{Review='High';Skipped='Info'}[$r]) @("HomeEdition=$isHome; needs admin for live state") 'Re-run as admin; Home = no BitLocker' }

$pending=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$lastHf=Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
$age=if($lastHf.InstalledOn){(New-TimeSpan -Start $lastHf.InstalledOn -End $Now).Days}else{9999}
Add-Finding 'Patch' 'P9' 'Pending reboot / last update' ($(if($pending -or $age -gt 35){'Review'}else{'Pass'})) ($(if($pending -or $age -gt 35){'Medium'}else{'Info'})) @("PendingReboot=$pending; LastHotfix=$($lastHf.HotFixID) ${age}d ago") 'Reboot if pending; enforce SLA'

$curAdmin=((whoami /groups) 2>$null | Select-String 'S-1-5-32-544') -ne $null
if($curAdmin){ Add-Finding 'Access' 'P10' 'Current user has local admin' 'Review' 'High' @("$env:USERDOMAIN\$env:USERNAME in Administrators") 'Policy: users should not have admin' }
else { Add-Finding 'Access' 'P10' 'Current user local admin' 'Pass' 'Info' @("$env:USERNAME is standard user") '' }

# =========================================================================
#  Export
# =========================================================================
$csv=Join-Path $OutDir "$Host1`_supplement.csv"
$json=Join-Path $OutDir "$Host1`_supplement.json"
$domCsv=Join-Path $OutDir "$Host1`_domains.csv"
$Findings | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
$domains | ForEach-Object { [pscustomobject]@{Domain=$_} } | Export-Csv -LiteralPath $domCsv -NoTypeInformation -Encoding UTF8
$summary=$Findings|Group-Object Result|ForEach-Object{@{$_.Name=$_.Count}}
[pscustomobject]@{
  metadata=[pscustomobject]@{hostname=$Host1;collected=$Now.ToString('s');scope='browser-dlp+policy-supplement';
    runAsAdmin=$IsAdmin;os=$os.Caption;uniqueUrls=$uniqUrls.Count;uniqueDomains=$domains.Count;totalChecks=$Findings.Count}
  summary=$summary; findings=$Findings
} | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $json -Encoding UTF8
Write-Host "   [+] $($Findings.Count) checks, $($uniqUrls.Count) URLs, $($domains.Count) domains (admin=$IsAdmin)."
Write-Host "       $csv"
Write-Host "       $json"
Write-Host "       $domCsv"
