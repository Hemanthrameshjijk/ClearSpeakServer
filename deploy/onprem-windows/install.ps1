<#
ClearSpeak Admin Server installer for Windows Server (2019, 2022, 2025). Run in an elevated PowerShell from this folder:

    powershell -ExecutionPolicy Bypass -File install.ps1 -Hostname clearspeak.company.local

Installs Python 3.12 if missing (from bundle\ in the release zip, else python.org), copies the server to -InstallDir
(without ClearSpeak Cloud code), creates .env with random secrets, an HTTPS certificate (self-signed unless
-CertFile/-KeyFile are given), the database tables, a scheduled task "ClearSpeak Admin Server" that runs it at boot as
SYSTEM (run_server.py restarts it if it stops) and a firewall rule for -Port on the Domain and Private networks.
No third-party service tool is needed. Running it again upgrades the code and keeps .env, the database, the server key
and uploaded files. Then open https://<Hostname>/setup and enter the activation code from ClearSpeak.

The call form model (optional, about 1.5 GB): with -FormModel <folder> (llama-server.exe, its DLLs and one .gguf), or a
form_model folder next to this script, it is copied to <DataDir>\files\form_model, and admins can fill call forms and ask
about a call on the call page with this server's own model. Without it, only the agents' PCs fill forms.

Speech-to-text on this server (optional): the faster-whisper package is installed when it can be (a failure only warns),
and with -AsrModel <folder> (a CTranslate2 Whisper model: model.bin, config.json, tokenizer.json, vocabulary.*), or an
asr_model folder next to this script, the model is copied to <DataDir>\files\asr_model. The server then transcribes
calls whose transcript is missing or partial from their recordings. Or download one later on the server with
    .venv\Scripts\python scripts\clearspeak_admin.py asr-model
#>
param(
    [Parameter(Mandatory = $true)][string]$Hostname,
    [string]$InstallDir = "C:\ClearSpeakAdmin",
    [string]$DataDir = "C:\ClearSpeakAdmin-data",
    [int]$Port = 443,
    [string]$CloudUrl = "https://clearspeak.quantanex.io",
    [string]$DatabaseUrl = "",
    [string]$CertFile = "",
    [string]$KeyFile = "",
    [string]$FormModel = "",
    [string]$AsrModel = ""
)
$ErrorActionPreference = "Stop"
$Task = "ClearSpeak Admin Server"
$RootKey = "d6b95cdae2d743359dd4488594286c120a8e5e5760852a99640e27d0988fc751"  # ClearSpeak's root public key (in every app)
$Repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Bundle = Join-Path $PSScriptRoot "bundle"

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this in PowerShell opened as Administrator." }

function Find-Python {
    foreach ($c in @("$env:ProgramFiles\Python312\python.exe", "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe")) { if (Test-Path $c) { return $c } }
    $py = Get-Command py -ErrorAction SilentlyContinue
    if ($py) { try { $p = & py -3.12 -c "import sys; print(sys.executable)" 2>$null; if ($LASTEXITCODE -eq 0 -and $p) { return $p.Trim() } } catch {} }
    return $null
}
function New-Secret([int]$n) { $b = New-Object byte[] $n; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); return ([Convert]::ToBase64String($b) -replace '[+/=]', '').Substring(0, $n) }
function Stop-Server {
    if (Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue }
    # Only this install's processes: their command line names its own data folder (cert, key and log paths). Another
    # copy of the server on this machine (for example ClearSpeak Cloud) is never touched.
    $mine = [regex]::Escape($DataDir)
    Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" | Where-Object { $_.CommandLine -match $mine } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
}

Write-Host "1/8 Python 3.12"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = "SilentlyContinue"  # Invoke-WebRequest is very slow in Windows PowerShell with the progress bar
$python = Find-Python
if (-not $python) {
    $pyExe = Join-Path $Bundle "python-3.12.8-amd64.exe"
    if (-not (Test-Path $pyExe)) {
        $pyExe = Join-Path $env:TEMP "python-3.12.8-amd64.exe"
        Invoke-WebRequest -UseBasicParsing "https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe" -OutFile $pyExe
    }
    $sig = Get-AuthenticodeSignature $pyExe
    if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "Python Software Foundation") { throw "The Python installer is not signed by the Python Software Foundation." }
    Start-Process $pyExe -ArgumentList "/quiet InstallAllUsers=1 PrependPath=0 Include_test=0 Include_launcher=0" -Wait
    $python = Find-Python
    if (-not $python) { throw "Python 3.12 did not install. Install it from python.org (all users) and run this again." }
}
Write-Host "   $python"

Write-Host "2/8 Stopping the running server (if any)"
Stop-Server

Write-Host "3/8 Copying the server to $InstallDir"
New-Item -ItemType Directory -Force $InstallDir, $DataDir, "$DataDir\files" | Out-Null
foreach ($item in @("licsrv", "migrations", "alembic.ini", "requirements.txt", "requirements-asr.txt", "scripts")) {
    $dst = Join-Path $InstallDir $item
    if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
    Copy-Item -Recurse (Join-Path $Repo $item) $dst
}
Copy-Item -Force (Join-Path $PSScriptRoot "run_server.py") (Join-Path $InstallDir "run_server.py")
Remove-Item -Recurse -Force (Join-Path $InstallDir "licsrv\cloud") -ErrorAction SilentlyContinue  # ClearSpeak Cloud code never goes to a customer
Get-ChildItem $InstallDir -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
foreach ($s in @("newkey.py", "make_cloud_key.py", "make_vectors.py")) { Remove-Item -Force (Join-Path $InstallDir "scripts\$s") -ErrorAction SilentlyContinue }
if (-not $FormModel -and (Test-Path (Join-Path $PSScriptRoot "form_model"))) { $FormModel = Join-Path $PSScriptRoot "form_model" }
if ($FormModel) {
    if (-not (Test-Path (Join-Path $FormModel "llama-server.exe")) -or -not (Get-ChildItem $FormModel -Filter "*.gguf")) {
        throw "-FormModel $FormModel needs llama-server.exe and a .gguf model file."
    }
    $fm = Join-Path $DataDir "files\form_model"
    Write-Host "    Copying the call form model to $fm"
    if (Test-Path $fm) { Remove-Item -Recurse -Force $fm }
    Copy-Item -Recurse $FormModel $fm
}

if (-not $AsrModel -and (Test-Path (Join-Path $PSScriptRoot "asr_model"))) { $AsrModel = Join-Path $PSScriptRoot "asr_model" }
if ($AsrModel) {
    if (-not (Test-Path (Join-Path $AsrModel "model.bin"))) { throw "-AsrModel $AsrModel needs model.bin (a CTranslate2 Whisper model folder)." }
    $am = Join-Path $DataDir "files\asr_model"
    Write-Host "    Copying the speech-to-text model to $am"
    if (Test-Path $am) { Remove-Item -Recurse -Force $am }
    Copy-Item -Recurse $AsrModel $am
}

Write-Host "4/8 Python packages"
$venv = Join-Path $InstallDir ".venv"
if (-not (Test-Path "$venv\Scripts\python.exe")) { & $python -m venv $venv }
$wheels = Join-Path $Bundle "wheels"  # in the release zip: no internet needed
if (Test-Path $wheels) {
    & "$venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check --no-index --find-links $wheels -r (Join-Path $InstallDir "requirements.txt")
} else {
    & "$venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check -r (Join-Path $InstallDir "requirements.txt")
}
if ($LASTEXITCODE -ne 0) { throw "pip install failed." }
$asrReq = Join-Path $InstallDir "requirements-asr.txt"
if (Test-Path $asrReq) {  # speech-to-text on this server: optional, so a failure here only warns
    if (Test-Path $wheels) {
        & "$venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check --no-index --find-links $wheels -r $asrReq
    } else {
        & "$venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check -r $asrReq
    }
    if ($LASTEXITCODE -ne 0) { Write-Warning "Speech-to-text (faster-whisper) could not be installed; the server runs without it." }
}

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
    if ($LASTEXITCODE -ne 0) { throw "Making the certificate failed." }
    Write-Host "   Self-signed. Agent PCs must trust $cert (Group Policy: Trusted Root), or rerun with -CertFile/-KeyFile."
}
icacls $key /inheritance:r /grant:r "Administrators:F" "SYSTEM:F" | Out-Null

Write-Host "7/8 Database tables"
Push-Location $InstallDir
try { & "$venv\Scripts\python.exe" -m alembic upgrade head; if ($LASTEXITCODE -ne 0) { throw "alembic upgrade failed." } } finally { Pop-Location }

Write-Host "8/8 Start at boot, and firewall"
$log = Join-Path $DataDir "server.log"
$action = New-ScheduledTaskAction -Execute "$venv\Scripts\python.exe" -WorkingDirectory $InstallDir `
    -Argument "run_server.py $Port `"$cert`" `"$key`" `"$log`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $Task -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description "ClearSpeak Admin Server (https on port $Port). Logs: $log" -Force | Out-Null
Start-ScheduledTask -TaskName $Task
if (-not (Get-NetFirewallRule -DisplayName "ClearSpeak Admin Server" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "ClearSpeak Admin Server" -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Domain, Private | Out-Null
}
$public = Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object NetworkCategory -eq "Public"
if ($public) { Write-Warning "This server's network '$($public[0].Name)' is set to Public, so the firewall rule does not apply to it. Set it to Private (or join the domain) for agents to reach the server." }

Write-Host "   Waiting for the server to answer..."
$url = if ($Port -eq 443) { "https://$Hostname" } else { "https://${Hostname}:$Port" }
$ok = $false
for ($i = 0; $i -lt 30 -and -not $ok; $i++) {
    Start-Sleep -Seconds 2
    try { $r = & curl.exe -sk "https://127.0.0.1:$Port/healthz"; $ok = ($r -match '"ok"') } catch {}
}
Write-Host ""
if ($ok) { Write-Host "Done. The Admin Server is running. Open $url/setup, create the owner sign-in and enter the activation code from ClearSpeak." }
else { Write-Warning "The server did not answer on port $Port yet. Look at $log" }
Write-Host "Logs: $log   Admin tool: cd $InstallDir; .venv\Scripts\python scripts\clearspeak_admin.py status"
