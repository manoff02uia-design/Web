# MANO Guard - Windows Firewall read-only audit
# This script does not create, remove, or modify firewall rules.
# Run in PowerShell. Administrator rights may be needed for complete details.

$ErrorActionPreference = "Stop"

Write-Host "=== Firewall profile status ==="
Get-NetFirewallProfile |
  Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction |
  Format-Table -AutoSize

Write-Host "`n=== Listening TCP endpoints ==="
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
  ForEach-Object {
    $process = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
    [PSCustomObject]@{
      LocalAddress = $_.LocalAddress
      LocalPort    = $_.LocalPort
      ProcessId    = $_.OwningProcess
      Process      = if ($process) { $process.ProcessName } else { "unknown" }
    }
  } | Sort-Object LocalPort | Format-Table -AutoSize

Write-Host "`n=== Enabled inbound allow rules ==="
Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue |
  Select-Object DisplayName, Profile, PolicyStoreSourceType |
  Format-Table -AutoSize

Write-Host "`nAudit only: review exposed ports and allow rules before changing policy."
Write-Host "Do not disable firewall profiles or apply blanket block rules remotely."
