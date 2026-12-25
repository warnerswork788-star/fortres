# Install Fortress as a Windows service. Run in an elevated PowerShell from a checked-out repo:
#   .\deploy\windows\install-fortress-service.ps1 -Prefix 'C:\Fortress'
# Requires Python 3.11+ on PATH. Creates a venv, installs deps, and registers a service via NSSM if present
# (recommended for a long-running process), else via New-Service wrapping the venv uvicorn.
param(
  [string]$Prefix = 'C:\Fortress',
  [int]$Port = 8000
)
$ErrorActionPreference = 'Stop'
$src = (Resolve-Path "$PSScriptRoot\..\..").Path

Write-Host "[fortress] installing into $Prefix"
New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
Copy-Item "$src\fortress" "$Prefix\fortress" -Recurse -Force
Copy-Item "$src\fortress_app.py","$src\requirements.txt" $Prefix -Force
python -m venv "$Prefix\venv"
# use `python -m pip` so pip can upgrade itself on Windows (the pip.exe can't replace itself while running)
& "$Prefix\venv\Scripts\python.exe" -m pip install --upgrade pip
& "$Prefix\venv\Scripts\python.exe" -m pip install -r "$Prefix\requirements.txt"

$uvicorn = "$Prefix\venv\Scripts\uvicorn.exe"
$args = "fortress_app:app --http fortress_app:GuardedH11Protocol --host 0.0.0.0 --port $Port --no-proxy-headers --no-server-header --timeout-keep-alive 5 --ws-max-size 1048576"

if (Get-Command nssm -ErrorAction SilentlyContinue) {
  nssm install Fortress $uvicorn $args
  nssm set Fortress AppDirectory $Prefix
  Write-Host "[fortress] set secrets as service env vars, then: nssm set Fortress AppEnvironmentExtra SERVER_SECRET=... GATEWAY_SECRET=... ALLOWED_HOSTS=... UPSTREAM_URL=..."
  Write-Host "[fortress] then: Start-Service Fortress"
} else {
  New-Service -Name Fortress -BinaryPathName "`"$uvicorn`" $args" -StartupType Automatic -DisplayName "Fortress security gateway"
  Write-Host "[fortress] New-Service created. Set machine env vars SERVER_SECRET/GATEWAY_SECRET/ALLOWED_HOSTS/UPSTREAM_URL, then: Start-Service Fortress"
  Write-Host "[fortress] (NSSM is recommended over New-Service for a Python process; install it and re-run for cleaner lifecycle.)"
}
Write-Host "[fortress] put HTTPS (IIS/ARR, nginx, or a cloud LB) in front of port $Port"
