# Starts the CyberShield X backend and dashboard.
#   .\start-server.ps1                       asks for the API key
#   $env:API_KEY = 'MyKey123'; .\start-server.ps1
#   .\start-server.ps1 -HostIP 192.168.72.1 -Port 8000
# The server must listen on the address your VMs can reach (the VMware NAT
# address of this computer, 192.168.72.1 in our lab), not on 0.0.0.0.
param([string]$HostIP = '192.168.72.1', [int]$Port = 8000)

Set-Location $PSScriptRoot
$python = Join-Path $PSScriptRoot 'venv\Scripts\python.exe'
if (-not (Test-Path $python)) { throw 'Run .\setup.ps1 first.' }

if (-not $env:API_KEY) {
    $secure = Read-Host 'API key (letters, numbers, - or _)' -AsSecureString
    $env:API_KEY = (New-Object System.Net.NetworkCredential('', $secure)).Password
}
if ($env:API_KEY -notmatch '^[A-Za-z0-9_-]+$') {
    throw 'The API key may only contain English letters, numbers, - or _ (the agents check this too).'
}

Write-Host "Dashboard: http://${HostIP}:$Port/dashboard"
& $python -m uvicorn main:app --host $HostIP --port $Port
