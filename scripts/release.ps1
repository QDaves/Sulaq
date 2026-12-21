param(
    [switch]$DebugTools
)
$ErrorActionPreference = "Stop"
$workspace = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME ".cargo" }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $HOME ".rustup" }
$remaps = @(
    "--remap-path-prefix=$HOME=home",
    "--remap-path-prefix=$cargoHome=cargo",
    "--remap-path-prefix=$rustupHome=rustup",
    "--remap-path-prefix=$workspace=sulaq"
)
$env:CARGO_ENCODED_RUSTFLAGS = ($remaps -join [char]0x1f)
$arguments = @("build", "--release", "--locked", "-p", "sulaq-app")
$suffix = ""
if ($DebugTools) {
    $arguments += @("--features", "sulaq-app/debug-tools")
    $suffix = "-debug"
}
Push-Location $workspace
try {
    & cargo @arguments
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $binary = Join-Path $workspace "target\release\sulaq.exe"
    if (Select-String -Path $binary -Pattern $HOME -SimpleMatch -Quiet) {
        Write-Error "release binary still contains the home folder path"
    }
    $version = (Select-String -Path (Join-Path $workspace "Cargo.toml") -Pattern '^version = "(.+)"$' | Select-Object -First 1).Matches[0].Groups[1].Value
    $name = "sulaq$suffix-$version-windows-x64"
    $folder = Join-Path $workspace "dist\$name"
    if (Test-Path $folder) { Remove-Item -Recurse -Force $folder }
    New-Item -ItemType Directory -Force $folder | Out-Null
    Copy-Item $binary (Join-Path $folder "sulaq.exe")
    $archive = Join-Path $workspace "dist\$name.zip"
    if (Test-Path $archive) { Remove-Item -Force $archive }
    Compress-Archive -Path $folder -DestinationPath $archive
    $archive
} finally {
    Pop-Location
}
