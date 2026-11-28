# ReconKit setup for Windows (PowerShell).
#   powershell -ExecutionPolicy Bypass -File .\setup.ps1
# Creates a virtual environment (.venv), installs the Python requirements and checks for Nmap.
# Nmap is optional: without it ReconKit uses its built-in Python engine.
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

function Say($m)  { Write-Host "[*] $m" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m) { Write-Host "[!] $m" -ForegroundColor Yellow }

$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) { $py = Get-Command py -ErrorAction SilentlyContinue }
if (-not $py) { throw "Python 3.9+ not found. Install it from https://www.python.org/downloads/ and re-run." }
$ver = & $py.Source -c "import sys;print('%d.%d' % sys.version_info[:2])"
if ([version]$ver -lt [version]"3.9") { throw "Python 3.9 or newer is required (found $ver)." }
Ok "Python $ver"

if (-not (Test-Path ".venv")) {
    Say "Creating virtual environment (.venv) ..."
    & $py.Source -m venv .venv
}
$venvPy = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
Say "Installing Python requirements ..."
& $venvPy -m pip install --quiet --upgrade pip
& $venvPy -m pip install --quiet -r requirements.txt
Ok "Python requirements installed"

if (-not (Get-Command nmap -ErrorAction SilentlyContinue)) {
    Warn "Nmap not found. For full features install it:  winget install Insecure.Nmap"
    Warn "(Without Nmap ReconKit still works with its Python engine.)"
}

Set-Content -Path "reconkit.ps1" -Value @'
# Runs ReconKit inside its virtual environment:  .\reconkit.ps1 full
& "$PSScriptRoot\.venv\Scripts\python.exe" "$PSScriptRoot\recon.py" @args
'@

Say "Health check:"
& $venvPy recon.py doctor

Write-Host @"

Setup finished.
Next steps:
  .\reconkit.ps1          # finds the hosts on your network, you pick one, it scans and reports
Use only on systems you are authorized to test.
"@
