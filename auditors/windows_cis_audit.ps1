<#
.SYNOPSIS
    Read-only Windows CIS Level 1 Benchmark Audit Collector.
.DESCRIPTION
    Evaluates local Windows host against 26 CIS Level 1 baseline controls covering
    account lockout policies, audit logging, unneeded services, firewall, and registry hardening.
    Emits structured JSON for compliance mapping and remediation script generation.
#>

param(
    [string]$OutputPath = ""
)

$ErrorActionPreference = "SilentlyContinue"
$results = @()

function Add-CheckResult {
    param(
        [string]$CisId,
        [string]$Status,
        [string]$Observed,
        [string]$Evidence
    )
    $script:results += [PSCustomObject]@{
        cis_id   = $CisId
        status   = $Status
        observed = $Observed
        evidence = $Evidence
    }
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try {
        if (Test-Path $Path) {
            $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
            return $item.$Name
        }
    } catch {
        return $null
    }
    return $null
}

# --- 1. Account & Lockout Policies (net accounts) ---
$netAccounts = (net accounts) -join "`n"
function Parse-NetAccountNumber {
    param([string]$Pattern)
    if ($netAccounts -match $Pattern) {
        return $Matches[1].Trim()
    }
    return $null
}

$pwHistory = Parse-NetAccountNumber "Length of password history maintained:\s+(\S+)"
if ($pwHistory -match "^\d+$" -and [int]$pwHistory -ge 24) {
    Add-CheckResult "WIN-1.1.1" "PASS" "$pwHistory" "net accounts password history"
} else {
    $obs = if ($pwHistory) { $pwHistory } else { "None" }
    Add-CheckResult "WIN-1.1.1" "FAIL" $obs "Password history < 24"
}

$maxPwAge = Parse-NetAccountNumber "Maximum password age \(days\):\s+(\S+)"
if ($maxPwAge -match "^\d+$" -and [int]$maxPwAge -le 365 -and [int]$maxPwAge -ge 1) {
    Add-CheckResult "WIN-1.1.2" "PASS" "$maxPwAge days" "net accounts max password age"
} else {
    $obs = if ($maxPwAge) { $maxPwAge } else { "Unlimited" }
    Add-CheckResult "WIN-1.1.2" "FAIL" $obs "Max password age > 365 or Unlimited"
}

$minPwLen = Parse-NetAccountNumber "Minimum password length:\s+(\d+)"
if ($minPwLen -match "^\d+$" -and [int]$minPwLen -ge 14) {
    Add-CheckResult "WIN-1.1.4" "PASS" "$minPwLen" "net accounts minimum password length"
} else {
    $obs = if ($minPwLen) { $minPwLen } else { "0" }
    Add-CheckResult "WIN-1.1.4" "FAIL" $obs "Minimum password length < 14"
}

$lockDuration = Parse-NetAccountNumber "Lockout duration \(minutes\):\s+(\d+)"
if ($lockDuration -match "^\d+$" -and [int]$lockDuration -ge 15) {
    Add-CheckResult "WIN-1.2.1" "PASS" "$lockDuration min" "net accounts lockout duration"
} else {
    $obs = if ($lockDuration) { $lockDuration } else { "Not Set" }
    Add-CheckResult "WIN-1.2.1" "FAIL" $obs "Lockout duration < 15 minutes"
}

$lockThreshold = Parse-NetAccountNumber "Lockout threshold:\s+(\S+)"
if ($lockThreshold -match "^\d+$" -and [int]$lockThreshold -ge 1 -and [int]$lockThreshold -le 5) {
    Add-CheckResult "WIN-1.2.2" "PASS" "$lockThreshold" "net accounts lockout threshold"
} else {
    $obs = if ($lockThreshold) { $lockThreshold } else { "Never" }
    Add-CheckResult "WIN-1.2.2" "FAIL" $obs "Lockout threshold > 5 or Never"
}

$lockWindow = Parse-NetAccountNumber "Lockout observation window \(minutes\):\s+(\d+)"
if ($lockWindow -match "^\d+$" -and [int]$lockWindow -ge 15) {
    Add-CheckResult "WIN-1.2.3" "PASS" "$lockWindow min" "net accounts observation window"
} else {
    $obs = if ($lockWindow) { $lockWindow } else { "Not Set" }
    Add-CheckResult "WIN-1.2.3" "FAIL" $obs "Lockout observation window < 15 minutes"
}

$guestUser = Get-LocalUser -Name "Guest"
if ($null -ne $guestUser) {
    $guestStatus = if (-not $guestUser.Enabled) { "PASS" } else { "FAIL" }
    Add-CheckResult "WIN-2.3.1.1" $guestStatus "Enabled=$($guestUser.Enabled)" "Get-LocalUser Guest"
} else {
    Add-CheckResult "WIN-2.3.1.1" "PASS" "Account absent/renamed" "Guest account not present"
}

# --- 2. Access Permissions & Registry Hardening ---
$lsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
$regChecks = @(
    @{ Id = "WIN-2.3.10.1"; Path = $lsaPath; Name = "RestrictAnonymousSAM"; Expected = 1 },
    @{ Id = "WIN-2.3.10.2"; Path = $lsaPath; Name = "RestrictAnonymous"; Expected = 1 },
    @{ Id = "WIN-2.3.11.7"; Path = $lsaPath; Name = "LmCompatibilityLevel"; Expected = 5 },
    @{ Id = "WIN-2.3.17.1"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "FilterAdministratorToken"; Expected = 1 },
    @{ Id = "WIN-2.3.17.6"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableLUA"; Expected = 1 },
    @{ Id = "WIN-18.9.59.3"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"; Name = "UserAuthentication"; Expected = 1 },
    @{ Id = "WIN-18.9.97.2"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"; Name = "EnableScriptBlockLogging"; Expected = 1 }
)

foreach ($chk in $regChecks) {
    $val = Get-RegValue -Path $chk.Path -Name $chk.Name
    if ($null -ne $val -and [int]$val -eq $chk.Expected) {
        Add-CheckResult $chk.Id "PASS" "$val" "$($chk.Path)\$($chk.Name)"
    } else {
        $obs = if ($null -eq $val) { "Not Configured" } else { "$val" }
        Add-CheckResult $chk.Id "FAIL" $obs "$($chk.Path)\$($chk.Name)"
    }
}

# --- 3. Unneeded Services & Network Hardening ---
$svcChecks = @(
    @{ Id = "WIN-5.21"; Service = "Spooler" },
    @{ Id = "WIN-5.27"; Service = "RemoteRegistry" },
    @{ Id = "WIN-5.34"; Service = "SSDPSRV" }
)
foreach ($svcChk in $svcChecks) {
    $svc = Get-Service -Name $svcChk.Service
    if ($null -eq $svc) {
        Add-CheckResult $svcChk.Id "PASS" "Service not installed" $svcChk.Service
    } elseif ($svc.Status -ne "Running" -and $svc.StartType -eq "Disabled") {
        Add-CheckResult $svcChk.Id "PASS" "Status=$($svc.Status), StartType=$($svc.StartType)" $svcChk.Service
    } else {
        Add-CheckResult $svcChk.Id "FAIL" "Status=$($svc.Status), StartType=$($svc.StartType)" $svcChk.Service
    }
}

$fwChecks = @(
    @{ Id = "WIN-9.1.1"; Profile = "Domain" },
    @{ Id = "WIN-9.2.1"; Profile = "Private" },
    @{ Id = "WIN-9.3.1"; Profile = "Public" }
)
foreach ($fw in $fwChecks) {
    $prof = Get-NetFirewallProfile -Name $fw.Profile
    if ($null -ne $prof -and $prof.Enabled -eq $true) {
        Add-CheckResult $fw.Id "PASS" "Enabled=True" "NetFirewallProfile $($fw.Profile)"
    } else {
        $obs = if ($null -eq $prof) { "Unknown" } else { "Enabled=$($prof.Enabled)" }
        Add-CheckResult $fw.Id "FAIL" $obs "NetFirewallProfile $($fw.Profile)"
    }
}

$smb1Val = Get-RegValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "SMB1"
$smb1FeatureEnabled = $false
try {
    $feat = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop
    if ($null -ne $feat -and $feat.State -eq "Enabled") { $smb1FeatureEnabled = $true }
} catch {
    # Non-elevated sessions rely on LanmanServer\Parameters\SMB1 and Get-SmbServerConfiguration
    try {
        $smbCfg = Get-SmbServerConfiguration -ErrorAction Stop
        if ($null -ne $smbCfg -and $smbCfg.EnableSMB1Protocol -eq $true) { $smb1FeatureEnabled = $true }
    } catch {}
}

if ($smb1Val -eq 0 -or (-not $smb1FeatureEnabled -and $null -eq $smb1Val)) {
    Add-CheckResult "WIN-18.4.4" "PASS" "SMB1 Disabled" "LanmanServer\Parameters\SMB1"
} elseif ($smb1Val -eq 1 -or $smb1FeatureEnabled) {
    Add-CheckResult "WIN-18.4.4" "FAIL" "SMB1 Enabled ($smb1Val)" "LanmanServer\Parameters\SMB1"
} else {
    Add-CheckResult "WIN-18.4.4" "PASS" "SMB1 Disabled" "LanmanServer\Parameters\SMB1"
}

# --- 4. Audit Logging & Endpoint Telemetry ---
$auditMap = @(
    @{ Id = "WIN-17.2.1"; Subcategory = "Credential Validation"; Require = "Success and Failure" },
    @{ Id = "WIN-17.5.4"; Subcategory = "Logon"; Require = "Success and Failure" },
    @{ Id = "WIN-17.3.1"; Subcategory = "Process Creation"; Require = "Success" },
    @{ Id = "WIN-17.6.1"; Subcategory = "Audit Policy Change"; Require = "Success and Failure" }
)
foreach ($aud in $auditMap) {
    $out = (auditpol /get /subcategory:"$($aud.Subcategory)" 2>&1) -join " "
    if ($LASTEXITCODE -ne 0 -or $out -match "Access is denied") {
        Add-CheckResult $aud.Id "ERROR" "Elevation required for auditpol" $aud.Subcategory
    } elseif ($out -match [regex]::Escape($aud.Require)) {
        Add-CheckResult $aud.Id "PASS" $aud.Require "auditpol $($aud.Subcategory)"
    } else {
        Add-CheckResult $aud.Id "FAIL" ($out.Trim() -replace "\s+", " ") "auditpol $($aud.Subcategory)"
    }
}

$mpPref = Get-MpPreference
if ($null -ne $mpPref) {
    $defStatus = if ($mpPref.DisableRealtimeMonitoring -eq $false) { "PASS" } else { "FAIL" }
    Add-CheckResult "WIN-18.9.45.1" $defStatus "DisableRealtimeMonitoring=$($mpPref.DisableRealtimeMonitoring)" "Get-MpPreference"
} else {
    $rtReg = Get-RegValue -Path "HKLM:\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection" -Name "DisableRealtimeMonitoring"
    if ($rtReg -eq 0 -or $null -eq $rtReg) {
        Add-CheckResult "WIN-18.9.45.1" "PASS" "Real-Time Protection Active" "Windows Defender Registry"
    } else {
        Add-CheckResult "WIN-18.9.45.1" "FAIL" "DisableRealtimeMonitoring=$rtReg" "Windows Defender Registry"
    }
}

$payload = [PSCustomObject]@{
    hostname   = $env:COMPUTERNAME
    platform   = "windows"
    audited_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    results    = $results
}

$json = $payload | ConvertTo-Json -Depth 5
if ($OutputPath -ne "") {
    $json | Out-File -FilePath $OutputPath -Encoding UTF8
} else {
    Write-Output $json
}
