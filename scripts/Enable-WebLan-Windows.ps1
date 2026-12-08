# AB Search — expose --web-lan from WSL2 (Windows NAT) to phones on your LAN.
# Run in an ELEVATED PowerShell window on Windows. Re-run if your WSL IP changes.
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [int]$Port = 8765,
    [ValidateSet("mirrored", "portproxy")]
    [string]$Method = "portproxy"
)

$ErrorActionPreference = "Stop"

function Get-WslIp {
    $output = (wsl.exe hostname -I).Trim()
    if (-not $output) { throw "Could not read WSL IP. Is WSL running? Try: wsl.exe -d Ubuntu hostname -I" }
    return $output.Split([char[]]@(' ', "`n", "`r"), [System.StringSplitOptions]::RemoveEmptyEntries)[0]
}

if ($Method -eq "mirrored") {
    $wslConfig = Join-Path $env:USERPROFILE ".wslconfig"
    Write-Host "Setting WSL networkingMode=mirrored in $wslConfig"
    if (Test-Path $wslConfig) { Copy-Item $wslConfig "$wslConfig.absearch-backup" -Force }
    $lines = @()
    if (Test-Path $wslConfig) { $lines = Get-Content $wslConfig }
    if ($lines -match "^\s*networkingMode\s*=") {
        $lines = $lines -replace "^\s*networkingMode\s*=.*", "networkingMode=mirrored"
    } elseif ($lines -match "^\s*\[wsl2\]\s*$") {
        $out = @()
        $inserted = $false
        foreach ($line in $lines) {
            $out += $line
            if (-not $inserted -and $line -match "^\s*\[wsl2\]\s*$") {
                $out += "networkingMode=mirrored"
                $inserted = $true
            }
        }
        $lines = $out
    } else {
        $lines += @("", "[wsl2]", "networkingMode=mirrored")
    }
    Set-Content -Path $wslConfig -Value $lines -Encoding utf8
    Write-Host "Run in PowerShell: wsl.exe --shutdown ; then restart WSL. No portproxy/firewall rule is added in mirrored mode."
    return
}

$wslIp = Get-WslIp
Write-Host "WSL IP: $wslIp"
Write-Host "Forwarding Windows :$Port  ->  WSL ${wslIp}:$Port"

netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=$Port 2>$null
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=$Port connectaddress=$wslIp connectport=$Port

$ruleName = "AB Search Web LAN $Port"
Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -RemoteAddress LocalSubnet | Out-Null

Write-Host "Done. On your phone (same LAN), open one of the printed http://<windows-lan-ip>:$Port/ URLs."
Write-Host "Re-run this script if the WSL IP changes. Run absearch with --web-lan, not only --web."
