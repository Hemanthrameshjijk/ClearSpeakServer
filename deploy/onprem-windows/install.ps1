<#
ClearSpeak Admin Server installer for Windows Server (2019, 2022, 2025). Run in an elevated PowerShell from this folder:

    powershell -ExecutionPolicy Bypass -File install.ps1 -Hostname clearspeak.company.local

Installs Python 3.12 and NSSM (winget) if missing, copies the server to -InstallDir (without ClearSpeak Cloud code),
creates .env with random secrets, an HTTPS certificate (self-signed unless -CertFile/-KeyFile are given), the database
tables, the Windows service "ClearSpeakAdminServer" and a firewall rule for -Port on the Domain and Private networks.
Running it again upgrades the code and keeps .env, the database, the server key and uploaded files.
Then open https://<Hostname>/setup and enter the activation code from ClearSpeak.
#>
param(
    [Parameter(Mandatory = $true)][string]$Hostname,
    [string]$InstallDir = "C:\ClearSpeakAdmin",
    [string]$DataDir = "C:\ClearSpeakAdmin-data",
    [int]$Port = 443,
    [string]$CloudUrl = "https://clearspeak.quantanex.io",
    [string]$DatabaseUrl = "",
    [string]$CertFile = "",
    [string]$KeyFile = ""
)
$ErrorActionPreference = "Stop"
$Service = "ClearSpeakAdminServer"
$RootKey = "d6b95cdae2d743359dd4488594286c120a8e5e5760852a99640e27d0988fc751"  # ClearSpeak's root public key (in every app)
$Repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this in PowerShell opened as Administrator." }

function Find-Python {
    foreach ($c in @("$env:ProgramFiles\Python312\python.exe", "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe")) { if (Test-Path $c) { return $c } }
    $py = Get-Command py -ErrorAction SilentlyContinue
    if ($py) { try { $p = & py -3.12 -c "import sys; print(sys.executable)" 2>$null; if ($LASTEXITCODE -eq 0 -and $p) { return $p.Trim() } } catch {} }
    return $null
}
function New-Secret([int]$n) { $b = New-Object byte[] $n; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); return ([Convert]::ToBase64String($b) -replace '[+/=]', '').Substring(0, $n) }

Write-Host "1/8 Python and NSSM"
$python = Find-Python
if (-not $python) {
    winget install --id Python.Python.3.12 -e --scope machine --accept-package-agreements --accept-source-agreements
    $python = Find-Python
    if (-not $python) { throw "Python 3.12 did not install. Install it from python.org (all users) and run this again." }
}
$nssm = (Get-Command nssm -ErrorAction SilentlyContinue).Source
if (-not $nssm) {
    winget install --id NSSM.NSSM -e --accept-package-agreements --accept-source-agreements
    $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")
    $nssm = (Get-Command nssm -ErrorAction SilentlyContinue).Source
    if (-not $nssm) { throw "NSSM did not install. Install it (nssm.cc) and run this again." }
}

Write-Host "2/8 Stopping the old service (if any)"
$svc = Get-Service $Service -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq "Running") { & $nssm stop $Service | Out-Null }

Write-Host "3/8 Copying the server to $InstallDir"
New-Item -ItemType Directory -Force $InstallDir, $DataDir, "$DataDir\files" | Out-Null
foreach ($item in @("licsrv", "migrations", "alembic.ini", "requirements.txt", "scripts")) {
    $dst = Join-Path $InstallDir $item
    if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
    Copy-Item -Recurse (Join-Path $Repo $item) $dst
}
Remove-Item -Recurse -Force (Join-Path $InstallDir "licsrv\cloud") -ErrorAction SilentlyContinue  # ClearSpeak Cloud code never goes to a customer
Get-ChildItem $InstallDir -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
foreach ($s in @("newkey.py", "make_cloud_key.py", "make_vectors.py")) { Remove-Item -Force (Join-Path $InstallDir "scripts\$s") -ErrorAction SilentlyContinue }

Write-Host "4/8 Python packages"
$venv = Join-Path $InstallDir ".venv"
if (-not (Test-Path "$venv\Scripts\python.exe")) { & $python -m venv $venv }
& "$venv\Scripts\python.exe" -m pip install --quiet --upgrade pip
& "$venv\Scripts\python.exe" -m pip install --quiet -r (Join-Path $InstallDir "requirements.txt")
if ($LASTEXITCODE -ne 0) { throw "pip install failed." }

Write-Host "5/8 Settings (.env)"
$envFile = Join-Path $InstallDir ".env"
if (-not (Test-Path $envFile)) {
    if (-not $DatabaseUrl) { $DatabaseUrl = "sqlite:///" + ($DataDir -replace '\\', '/') + "/licsrv.db" }
    $base = if ($Port -eq 443) { "https://$Hostname" } else { "https://${Hostname}:$Port" }
    @(
        "LICSRV_MODE=onprem",
        "LICSRV_DATABASE_URL=$DatabaseUrl",
        "LICSRV_KEY_PASSPHRASE=$(New-Secret 32)",
        "LICSRV_SESSION_SECRET=$(New-Secret 48)",
        "LICSRV_EXPECTED_PUBLIC_KEY=$RootKey",
        "LICSRV_SERVER_KEY_FILE=$($DataDir -replace '\\', '/')/server.key",
        "LICSRV_DATA_DIR=$($DataDir -replace '\\', '/')/files",
        "LICSRV_CLOUD_URL=$CloudUrl",
        "LICSRV_PUBLIC_URL=$base",
        "LICSRV_COOKIE_SECURE=true"
    ) | Set-Content -Encoding ascii $envFile
    icacls $envFile /inheritance:r /grant:r "Administrators:F" "SYSTEM:F" | Out-Null
    Write-Host "   Wrote $envFile. BACK IT UP: without LICSRV_KEY_PASSPHRASE the server key cannot be opened."
} else { Write-Host "   Keeping the existing $envFile" }

Write-Host "6/8 HTTPS certificate"
$cert = Join-Path $DataDir "tls-cert.pem"; $key = Join-Path $DataDir "tls-key.pem"
if ($CertFile -and $KeyFile) { Copy-Item -Force $CertFile $cert; Copy-Item -Force $KeyFile $key }
elseif (-not (Test-Path $cert)) {
    & "$venv\Scripts\python.exe" (Join-Path $PSScriptRoot "make_cert.py") $Hostname $cert $key
    Write-Host "   Self-signed. Push $cert to agent PCs' Trusted Root store by Group Policy, or rerun with -CertFile/-KeyFile."
}
icacls $key /inheritance:r /grant:r "Administrators:F" "SYSTEM:F" | Out-Null

Write-Host "7/8 Database tables"
Push-Location $InstallDir
try { & "$venv\Scripts\python.exe" -m alembic upgrade head; if ($LASTEXITCODE -ne 0) { throw "alembic upgrade failed." } } finally { Pop-Location }

Write-Host "8/8 Service and firewall"
if (-not (Get-Service $Service -ErrorAction SilentlyContinue)) { & $nssm install $Service "$venv\Scripts\python.exe" | Out-Null }
& $nssm set $Service AppParameters "-m uvicorn licsrv.wsgi:app --host 0.0.0.0 --port $Port --ssl-certfile `"$cert`" --ssl-keyfile `"$key`" --proxy-headers" | Out-Null
& $nssm set $Service AppDirectory $InstallDir | Out-Null
& $nssm set $Service DisplayName "ClearSpeak Admin Server" | Out-Null
& $nssm set $Service Start SERVICE_AUTO_START | Out-Null
& $nssm set $Service AppStdout (Join-Path $DataDir "service.log") | Out-Null
& $nssm set $Service AppStderr (Join-Path $DataDir "service.log") | Out-Null
& $nssm set $Service AppRotateFiles 1 | Out-Null
& $nssm set $Service AppRotateBytes 10485760 | Out-Null
& $nssm start $Service | Out-Null
if (-not (Get-NetFirewallRule -DisplayName "ClearSpeak Admin Server" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "ClearSpeak Admin Server" -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Domain, Private | Out-Null
}
Start-Sleep -Seconds 5
$url = if ($Port -eq 443) { "https://$Hostname" } else { "https://${Hostname}:$Port" }
Write-Host ""
Write-Host "Done. Service: $((Get-Service $Service).Status). Open $url/setup, create the owner sign-in and enter the activation code from ClearSpeak."
Write-Host "Logs: $DataDir\service.log   Admin tool: cd $InstallDir; .venv\Scripts\python scripts\clearspeak_admin.py status"
