$ErrorActionPreference = 'Continue'
Set-Location $PSScriptRoot
$env:CARGO_TARGET_DIR = 'C:\Users\user\AppData\Local\Temp\opencode\hivec2cli_target'
& cargo build --release 2>&1
Write-Host ("exit: " + $LASTEXITCODE)
if ($LASTEXITCODE -eq 0) {
  Copy-Item "$env:CARGO_TARGET_DIR\release\hivec2-client.exe" '.\hivec2-client.exe' -Force
  Get-Item '.\hivec2-client.exe' | Select-Object Name, Length
}
