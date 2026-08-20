# SentinelsX installation script for Windows PowerShell.
# Creates a virtual environment, installs dependencies, initialises the
# encrypted secrets vault and creates the default admin user.
#
# Usage:  powershell -ExecutionPolicy Bypass -File install.ps1

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Parent = Split-Path -Parent $Root
$Venv = Join-Path $Root ".venv"

Write-Host "==> SentinelsX installer (Windows)"
Write-Host "    project root: $Root"

# 1. Virtual environment.
if (-not (Test-Path $Venv)) {
    Write-Host "==> Creating virtual environment (.venv)"
    python -m venv $Venv
}
& (Join-Path $Venv "Scripts\Activate.ps1")

# 2. Dependencies.
Write-Host "==> Installing dependencies"
python -m pip install --upgrade pip | Out-Null
python -m pip install -r (Join-Path $Root "requirements.txt")

# 3. Data directories.
Write-Host "==> Creating data directories"
@("data\wordlists", "data\payloads", "data\profiles", "logs", "reports") | ForEach-Object {
    New-Item -ItemType Directory -Force -Path (Join-Path $Root $_) | Out-Null
}

$env:PYTHONPATH = $Parent

# 4. Encrypted vault.
if (-not (Test-Path (Join-Path $Root "config\vault.enc"))) {
    Write-Host "==> Initialising the encrypted secrets vault"
    $Master = Read-Host -AsSecureString "Master password"
    $Master2 = Read-Host -AsSecureString "Repeat master password"
    $P1 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto(
        [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Master))
    $P2 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto(
        [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Master2))
    if ($P1 -ne $P2 -or [string]::IsNullOrEmpty($P1)) {
        throw "Passwords do not match (or are empty). Aborting."
    }
    python -m sentinelsx.cli.main admin init-vault --master-password $P1 | Out-Null
    python -m sentinelsx.cli.main admin generate-keys --master-password $P1 | Out-Null
} else {
    Write-Host "==> Vault already exists, skipping initialisation"
}

# 5. Default admin user.
$AdminUser = if ($env:SENTINELSX_ADMIN_USER) { $env:SENTINELSX_ADMIN_USER } else { "admin" }
$env:ADMIN_USER = $AdminUser
$Exists = & python -c "import os,sys; sys.path.insert(0, os.environ['PYTHONPATH']); from sentinelsx.core.database import init_db, get_session; from sentinelsx.core import auth; init_db(); s=get_session(); sys.exit(0 if s.query(auth.User).filter_by(username=os.environ['ADMIN_USER']).first() else 1)" 2>$null
if ($LASTEXITCODE -eq 1) {
    Write-Host "==> Creating default admin user ($AdminUser)"
    $AdminPass = Read-Host -AsSecureString "Admin password"
    $AdminPass = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto(
        [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($AdminPass))
    $env:ADMIN_PASSWORD = $AdminPass
    & python -c "import os,sys; sys.path.insert(0, os.environ['PYTHONPATH']); from sentinelsx.core.database import init_db; from sentinelsx.core.auth import create_user; init_db(); create_user(os.environ['ADMIN_USER'], os.environ['ADMIN_PASSWORD'], role='admin')"
    Remove-Item Env:ADMIN_PASSWORD
} else {
    Write-Host "==> Admin user '$AdminUser' already exists, skipping"
}

Write-Host ""
Write-Host "==> Installation complete."
Write-Host "    Activate:  $(Join-Path $Venv 'Scripts\Activate.ps1')"
Write-Host "    Run:       python -m sentinelsx.cli.main --help"
