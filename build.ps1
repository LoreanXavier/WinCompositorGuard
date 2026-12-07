# Builds WinCompositorGuard.exe (standalone zero-dependency x64 Windows binary)
# Supports GCC/MinGW-w64 (g++ + windres) or MSVC (cl.exe + rc.exe).
param(
    [switch]$Strip
)
$ErrorActionPreference = "Stop"

$root = $PSScriptRoot
$outDir = Join-Path $root "build"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$outExe = Join-Path $outDir "WinCompositorGuard.exe"
$src = Join-Path $root "src\main.cpp"
$rc  = Join-Path $root "src\app.rc"

if (Get-Command g++ -ErrorAction SilentlyContinue) {
    Write-Host "Building with g++ (MinGW-w64)..."
    $resObj = Join-Path $outDir "app.res.o"
    if (Get-Command windres -ErrorAction SilentlyContinue) {
        & windres $rc -O coff -o $resObj
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    $flags = @("-std=c++20", "-O2", "-Wall", "-Wextra", "-mwindows", "-municode", "-static", "-static-libgcc", "-static-libstdc++")
    if ($Strip) { $flags += "-s" }
    $inputs = @($src)
    if (Test-Path $resObj) { $inputs += $resObj }
    & g++ @flags @inputs -o $outExe -lbcrypt -ldwmapi -ldxgi -lgdi32 -lpsapi -ladvapi32 -lshell32 -luser32 -lole32 -lwinhttp -loleaut32 -ltaskschd -luuid
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} elseif (Get-Command cl -ErrorAction SilentlyContinue) {
    Write-Host "Building with MSVC (cl.exe)..."
    $resFile = Join-Path $outDir "app.res"
    $inputs = @($src)
    if (Get-Command rc -ErrorAction SilentlyContinue) {
        & rc /nologo /fo $resFile $rc
        if ($LASTEXITCODE -eq 0) { $inputs += $resFile }
    }
    & cl /nologo /std:c++20 /O2 /W4 /EHsc /MT /DUNICODE /D_UNICODE @inputs /Fe:$outExe /link /SUBSYSTEM:WINDOWS /DEPENDENTLOADFLAG:0x800 bcrypt.lib dwmapi.lib dxgi.lib gdi32.lib psapi.lib advapi32.lib shell32.lib user32.lib ole32.lib winhttp.lib oleaut32.lib taskschd.lib uuid.lib
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    throw "No C++20 compiler found. Install MinGW-w64 (g++) or Visual Studio Build Tools (cl.exe)."
}

$sizeKb = [math]::Round((Get-Item $outExe).Length / 1KB, 1)
$hash = (Get-FileHash -Path $outExe -Algorithm SHA256).Hash.ToLower()
Write-Host "Built $outExe ($sizeKb KB)"
Write-Host "SHA256: $hash"
