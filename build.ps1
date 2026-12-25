# Builds build\pawlice.exe (a single file: installer, service and cat all in one).
# Usage:  .\build.ps1          build
#         .\build.ps1 -Test    run the rule tests first
#         .\build.ps1 -Icon    regenerate the icon/version resource (needs internet the first time)
param([switch]$Test, [switch]$Icon)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if ($Test) { go test ./rules/; if ($LASTEXITCODE) { exit 1 } }

if ($Icon) {
    go build -o build\pawlice.exe .
    & .\build\pawlice.exe render assets\preview | Out-Null
    Copy-Item assets\preview\icon.png assets\icon.png -Force
    go run github.com/tc-hib/go-winres@v0.3.3 simply --arch amd64 --icon assets\icon.png --manifest none `
        --product-name Pawlice --file-description "Pawlice - police cat security" `
        --product-version 0.1.0 --file-version 0.1.0 --copyright Pawlice
}

# -H windowsgui: no console window.  -s -w: smaller file.  -trimpath: no local folder names inside the exe.
go build -trimpath -ldflags "-H windowsgui -s -w" -o build\pawlice.exe .
if ($LASTEXITCODE) { exit 1 }
Get-Item build\pawlice.exe | Select-Object Name, @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }
