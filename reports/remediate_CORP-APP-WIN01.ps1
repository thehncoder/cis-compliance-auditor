<#
  Auto-Generated CIS Level 1 Hardening Script for CORP-APP-WIN01
  Baseline Score Prior to Remediation: 65.4%
  IMPORTANT: Review and test in staging before applying to production servers.
#>
param([switch]$DryRun = $true)

# [WIN-1.1.4] (High) Minimum password length >= 14 characters
# Frameworks: NIST CSF=PR.AC-1 | NIST 800-53=IA-5(1) | ISO 27001=A.5.17
# Observed: 8 | Expected: >= 14
if ($DryRun) { Write-Host '[DRY-RUN] Would apply WIN-1.1.4: net accounts /minpwlen:14' }
else { net accounts /minpwlen:14 }

# [WIN-1.2.2] (High) Account lockout threshold <= 5 invalid logon attempts
# Frameworks: NIST CSF=PR.AC-7 | NIST 800-53=AC-7 | ISO 27001=A.8.5
# Observed: Never | Expected: 1..5
if ($DryRun) { Write-Host '[DRY-RUN] Would apply WIN-1.2.2: net accounts /lockoutthreshold:5' }
else { net accounts /lockoutthreshold:5 }

# [WIN-2.3.10.2] (High) Network access: Do not allow anonymous enumeration of SAM accounts and shares
# Frameworks: NIST CSF=PR.AC-4 | NIST 800-53=AC-3 | ISO 27001=A.5.15
# Observed: 0 | Expected: 1 (Enabled)
if ($DryRun) { Write-Host '[DRY-RUN] Would apply WIN-2.3.10.2: Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RestrictAnonymous' -Value 1' }
else { Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RestrictAnonymous' -Value 1 }

# [WIN-2.3.11.7] (Critical) Network security: LAN Manager authentication level set to Send NTLMv2 response only
# Frameworks: NIST CSF=PR.DS-2 | NIST 800-53=IA-5 | ISO 27001=A.8.24
# Observed: 3 | Expected: 5 (NTLMv2 only, refuse LM & NTLM)
if ($DryRun) { Write-Host '[DRY-RUN] Would apply WIN-2.3.11.7: Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LmCompatibilityLevel' -Value 5' }
else { Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LmCompatibilityLevel' -Value 5 }

# [WIN-5.21] (Critical) Disable Print Spooler (Spooler) service on non-print servers
# Frameworks: NIST CSF=PR.IP-1 | NIST 800-53=CM-7 | ISO 27001=A.8.9
# Observed: Status=Running, StartType=Automatic | Expected: Stopped / Disabled
if ($DryRun) { Write-Host '[DRY-RUN] Would apply WIN-5.21: Stop-Service -Name 'Spooler' -Force; Set-Service -Name 'Spooler' -StartupType Disabled' }
else { Stop-Service -Name 'Spooler' -Force; Set-Service -Name 'Spooler' -StartupType Disabled }

# [WIN-5.34] (Medium) Disable SSDP Discovery (SSDPSRV) service
# Frameworks: NIST CSF=PR.IP-1 | NIST 800-53=CM-7 | ISO 27001=A.8.9
# Observed: Status=Running, StartType=Manual | Expected: Stopped / Disabled
if ($DryRun) { Write-Host '[DRY-RUN] Would apply WIN-5.34: Stop-Service -Name 'SSDPSRV' -Force; Set-Service -Name 'SSDPSRV' -StartupType Disabled' }
else { Stop-Service -Name 'SSDPSRV' -Force; Set-Service -Name 'SSDPSRV' -StartupType Disabled }

# [WIN-18.4.4] (Critical) Configure SMB v1 server/client driver to Disabled
# Frameworks: NIST CSF=PR.IP-1 | NIST 800-53=CM-7 | ISO 27001=A.8.9
# Observed: SMB1=1 | Expected: 0 (Disabled)
if ($DryRun) { Write-Host '[DRY-RUN] Would apply WIN-18.4.4: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force' }
else { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force }

# [WIN-18.9.97.2] (High) Turn on PowerShell Script Block Logging
# Frameworks: NIST CSF=DE.CM-1 | NIST 800-53=AU-3 | ISO 27001=A.8.15
# Observed: Not Configured | Expected: 1 (Enabled)
if ($DryRun) { Write-Host '[DRY-RUN] Would apply WIN-18.9.97.2: New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name 'EnableScriptBlockLogging' -Value 1' }
else { New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name 'EnableScriptBlockLogging' -Value 1 }

# [WIN-17.3.1] (High) Audit Process Creation set to Success
# Frameworks: NIST CSF=DE.CM-1 | NIST 800-53=AU-12 | ISO 27001=A.8.15
# Observed: No Auditing | Expected: Success
if ($DryRun) { Write-Host '[DRY-RUN] Would apply WIN-17.3.1: auditpol /set /subcategory:"Process Creation" /success:enable' }
else { auditpol /set /subcategory:"Process Creation" /success:enable }
