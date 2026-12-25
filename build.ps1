# Builds Pawlice. One file per system: installer, service and cat all in one.
# Usage:  .\build.ps1          build build\pawlice.exe (Windows)
#         .\build.ps1 -All     also build the Linux and macOS programs (Intel and ARM)
#         .\build.ps1 -Test    run the rule tests first
#         .\build.ps1 -Icon    regenerate the icon/version resource (needs internet the first time)
param([switch]$Test, [switch]$Icon, [switch]$All)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if ($Test) { go test ./rules/; if ($LASTEXITCODE) { exit 1 } }

if ($Icon) {
    go build -o build\pawlice.exe .
    & .\build\pawlice.exe render assets\preview | Out-Null
    Copy-Item assets\preview\icon.png assets\icon.png -Force
    go run github.com/tc-hib/go-winres@v0.3.3 simply --arch amd64 --icon assets\icon.png --manifest none `
        --product-name Pawlice --file-description "Pawlice - police cat security" `
        --product-version 0.3.0 --file-version 0.3.0 --copyright Pawlice
}

# -H windowsgui: no console window.  -s -w: smaller file.  -trimpath: no local folder names inside the exe.
go build -trimpath -ldflags "-H windowsgui -s -w" -o build\pawlice.exe .
if ($LASTEXITCODE) { exit 1 }

if ($All) {
    # Pure Go, no C compiler: every system can be built from any system.
    $env:CGO_ENABLED = '0'
    try {
        foreach ($t in @('linux/amd64', 'linux/arm64', 'darwin/amd64', 'darwin/arm64')) {
            $env:GOOS, $env:GOARCH = $t.Split('/')
            go build -trimpath -ldflags "-s -w" -o "build\pawlice-$($env:GOOS)-$($env:GOARCH)" .
            if ($LASTEXITCODE) { exit 1 }
        }
    }
    finally { Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue }
}
Get-ChildItem build\pawlice* | Select-Object Name, @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }
