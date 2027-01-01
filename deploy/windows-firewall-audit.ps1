# Read-only Windows Firewall audit. Does not modify firewall settings.
$ErrorActionPreference = "Stop"

Write-Host "=== Firewall profiles ==="
Get-NetFirewallProfile |
    Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction |
    Format-Table -AutoSize

Write-Host "`n=== Listening TCP endpoints ==="
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, OwningProcess |
    Sort-Object LocalPort |
    Format-Table -AutoSize

Write-Host "`n=== Enabled inbound allow rules ==="
Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow |
    Select-Object DisplayName, Profile, PolicyStoreSourceType |
    Sort-Object DisplayName |
    Format-Table -AutoSize

Write-Host "`nAudit complete. No firewall rules were changed."
