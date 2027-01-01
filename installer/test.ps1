# Installs, updates and uninstalls the real package. Changes this computer: use a spare machine or VM.
$ErrorActionPreference = 'Stop'
$setup = (Get-ChildItem "$PSScriptRoot\..\dist\FileGuard-*-setup.exe").FullName
$app = "$env:ProgramFiles\FileGuard"
$menu = 'Registry::HKEY_LOCAL_MACHINE\Software\Classes\Directory\shell\FileGuard\command'

function Assert($condition, $message) {
    if (-not $condition) { throw "FAILED: $message" }
    Write-Host "ok: $message"
}

foreach ($round in 'install', 'update') {
    $process = Start-Process $setup '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -Wait -PassThru
    Assert ($process.ExitCode -eq 0) "$round finishes"
    Assert ((Get-Service FileGuard).Status -eq 'Running') "service runs after $round"
}
$service = Get-CimInstance Win32_Service -Filter "Name='FileGuard'"
Assert ($service.StartMode -eq 'Auto') 'service starts with Windows'
Assert ($service.StartName -eq 'LocalSystem') 'service runs as SYSTEM'
Assert ((Get-Item -LiteralPath $menu).GetValue('') -eq "`"$app\FileGuard.exe`" --action `"%1`"") 'right-click entry points to the program'
Start-Sleep 2
Assert (-not (Get-ChildItem "$app\Data" -ErrorAction SilentlyContinue)) 'settings are not readable'

$process = Start-Process "$app\unins000.exe" '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -Wait -PassThru
Assert ($process.ExitCode -eq 0) 'uninstall finishes'
Start-Sleep 2
Assert (-not (Get-Service FileGuard -ErrorAction SilentlyContinue)) 'service is gone'
Assert (-not (Test-Path $app)) 'program folder is gone'
Assert (-not (Test-Path -LiteralPath $menu)) 'right-click entry is gone'
