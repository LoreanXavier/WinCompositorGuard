# One-line idempotent installer / updater for WinCompositorGuard
# A running release through v1.0.2 requires the reboot procedure described below.
# Usage:
#   irm https://raw.githubusercontent.com/LoreanXavier/WinCompositorGuard/main/install.ps1 | iex
$ErrorActionPreference = "Stop"

$repo = "LoreanXavier/WinCompositorGuard"
$tempExe = Join-Path $env:TEMP "WinCompositorGuard-setup.exe"

Write-Host "Fetching latest release metadata from github.com/$repo..."
$release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers @{ "User-Agent" = "WinCompositorGuard-Installer" }
$asset = $release.assets | Where-Object { $_.name -eq "WinCompositorGuard.exe" } | Select-Object -First 1
if (-not $asset) {
    throw "No WinCompositorGuard.exe asset found in release $($release.tag_name)."
}

Write-Host "Downloading WinCompositorGuard $($release.tag_name)..."
Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tempExe -UseBasicParsing

# Verify SHA256 against SHA256SUMS.txt before executing (handles PowerShell 5.1 byte[] Content)
$sumAsset = $release.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1
if ($sumAsset) {
    $sumResp = Invoke-WebRequest -Uri $sumAsset.browser_download_url -UseBasicParsing
    $sums = if ($sumResp.Content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($sumResp.Content) } else { [string]$sumResp.Content }
    $matchLine = ($sums -split "`r?`n" | Where-Object { $_ -match "WinCompositorGuard\.exe" } | Select-Object -First 1)
    if ($matchLine) {
        $expected = ($matchLine -replace "\s+.*$", "").Trim().ToLower()
        $actual = (Get-FileHash -Path $tempExe -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $expected) {
            Remove-Item -Force -ErrorAction SilentlyContinue $tempExe
            throw "SHA256 mismatch: expected $expected, got $actual"
        }
        Write-Host "SHA256 verified: $actual"
    }
}

Write-Host "Installing elevated zero-UAC logon task and starting WinCompositorGuard..."
$p = Start-Process -FilePath $tempExe -ArgumentList "--install" -Verb RunAs -Wait -PassThru
Remove-Item -Force -ErrorAction SilentlyContinue $tempExe
if ($p.ExitCode -ne 0) {
    switch ($p.ExitCode) {
        2 { throw "Setup found a running instance without a compatible shutdown channel. Disable the WinCompositorGuard task in Task Scheduler, reboot, then run this installer again." }
        3 { throw "The previous instance stopped before completing the handoff. Reboot before retrying setup." }
        4 { throw "Setup could not obtain maintenance access or confirm shutdown. Wait for other maintenance to finish, close any WinCompositorGuard menus or dialogs, exit from the tray if available, then retry." }
        5 { throw "Setup could not copy the executable. Check access to %LOCALAPPDATA%\WinCompositorGuard and retry." }
        6 { throw "Setup could not register the WinCompositorGuard logon task. Check Task Scheduler and retry." }
        7 { throw "Setup registered the logon task but could not confirm launch. Try starting the WinCompositorGuard task in Task Scheduler." }
    }
    throw "WinCompositorGuard --install failed with exit code $($p.ExitCode)."
}

Write-Host "Done. WinCompositorGuard $($release.tag_name) is active in the system tray (check the ^ overflow menu if hidden) and will start automatically at logon."
