# One-line idempotent installer / updater for WinCompositorGuard
# Safe to run repeatedly; legacy headless/silent instances through v1.0.2 require the reboot procedure below.
# Usage:
#   irm https://raw.githubusercontent.com/LoreanXavier/WinCompositorGuard/main/install.ps1 | iex
$ErrorActionPreference = "Stop"

$repo = "LoreanXavier/WinCompositorGuard"

# Prefer the full long path under $env:LOCALAPPDATA\Temp to avoid Windows PowerShell 5.1
# issues with 8.3 short paths (e.g. C:\Users\USERNA~1) when usernames contain spaces.
$tempDir = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "Temp" } else { [System.IO.Path]::GetTempPath() }
if (-not [System.IO.Directory]::Exists($tempDir)) {
    $tempDir = [System.IO.Path]::GetTempPath()
}
$tempExe = Join-Path $tempDir "WinCompositorGuard-setup.exe"

# Give up after 30 seconds without an answer or without new data. A slow download that keeps moving is
# never cut off. -TimeoutSec only covers the wait for the headers; the gaps in a download need
# -OperationTimeoutSeconds (PowerShell 7.4+) or, in Windows PowerShell 5.1, the read timeout of the
# underlying request, which its cmdlets do not expose.
$webLimits = @{ TimeoutSec = 30 }
if ((Get-Command Invoke-WebRequest).Parameters.ContainsKey("OperationTimeoutSeconds")) {
    $webLimits.OperationTimeoutSeconds = 30
} elseif ($PSVersionTable.PSVersion.Major -lt 6) {
    class WcgRequestCreator : System.Net.IWebRequestCreate {
        [System.Net.WebRequest] Create([uri]$uri) {
            $request = [System.Net.WebRequest]::CreateDefault($uri)
            $request.ReadWriteTimeout = 30000
            return $request
        }
    }
    foreach ($prefix in "https://api.github.com/repos/$repo/", "https://github.com/$repo/") {
        $null = [System.Net.WebRequest]::RegisterPrefix($prefix, [WcgRequestCreator]::new())
    }
}

Write-Host "Fetching latest release metadata from github.com/$repo..."
$release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers @{ "User-Agent" = "WinCompositorGuard-Installer" } @webLimits
$asset = $release.assets | Where-Object { $_.name -eq "WinCompositorGuard.exe" } | Select-Object -First 1
if (-not $asset) {
    throw "No WinCompositorGuard.exe asset found in release $($release.tag_name)."
}

try {
    Write-Host "Downloading WinCompositorGuard $($release.tag_name)..."
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tempExe -UseBasicParsing @webLimits

    # Verify SHA256 against SHA256SUMS.txt before executing (handles PowerShell 5.1 byte[] Content).
    # A release without a usable checksum is refused: the binary is about to run elevated.
    $sumAsset = $release.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1
    if (-not $sumAsset) {
        throw "Release $($release.tag_name) has no SHA256SUMS.txt, so the download cannot be verified. Nothing was installed."
    }
    $sumResp = Invoke-WebRequest -Uri $sumAsset.browser_download_url -UseBasicParsing @webLimits
    $sums = if ($sumResp.Content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($sumResp.Content) } else { [string]$sumResp.Content }
    $matchLine = ($sums -split "`r?`n" | Where-Object { $_ -match "^[0-9a-fA-F]{64}\s+\*?WinCompositorGuard\.exe\s*$" } | Select-Object -First 1)
    if (-not $matchLine) {
        throw "SHA256SUMS.txt in release $($release.tag_name) has no entry for WinCompositorGuard.exe. Nothing was installed."
    }
    $expected = ($matchLine -replace "\s+.*$", "").Trim().ToLower()
    $actual = (Get-FileHash -LiteralPath $tempExe -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected) {
        throw "SHA256 mismatch: expected $expected, got $actual"
    }
    Write-Host "SHA256 verified: $actual"

    # The checksum only proves the download matches the release. An Authenticode signature also
    # proves who built it. Unsigned releases are still accepted; a broken signature never is.
    $sig = Get-AuthenticodeSignature -LiteralPath $tempExe
    if ($sig.Status -eq "Valid") {
        Write-Host "Signature verified: $($sig.SignerCertificate.Subject)"
    } elseif ($sig.Status -eq "NotSigned") {
        Write-Host "Note: this release is not code-signed. Windows SmartScreen or your antivirus may warn about it."
    } else {
        throw "The downloaded file has an invalid signature ($($sig.Status): $($sig.StatusMessage)). Nothing was installed."
    }

    Write-Host "Installing elevated zero-UAC logon task and starting WinCompositorGuard..."
    $p = Start-Process -FilePath $tempExe -ArgumentList "--install" -Verb RunAs -Wait -PassThru
    if ($p.ExitCode -ne 0) {
        switch ($p.ExitCode) {
            2 { throw "Setup found a running instance without a compatible shutdown channel. Disable the WinCompositorGuard task in Task Scheduler, reboot, then run this installer again." }
            3 { throw "The previous instance stopped before completing the handoff. Reboot before retrying setup." }
            4 { throw "Setup could not obtain maintenance access or confirm shutdown. Wait for other maintenance to finish, close any WinCompositorGuard menus or dialogs, exit from the tray if available, then retry." }
            5 { throw "Setup could not copy the executable. Check access to %ProgramFiles%\WinCompositorGuard and retry." }
            6 { throw "Setup could not register the WinCompositorGuard logon task. Check Task Scheduler and retry." }
            7 { throw "Setup registered the logon task but could not confirm launch. Try starting the WinCompositorGuard task in Task Scheduler." }
        }
        throw "WinCompositorGuard --install failed with exit code $($p.ExitCode)."
    }
} finally {
    try {
        if ([System.IO.File]::Exists($tempExe)) {
            [System.IO.File]::Delete($tempExe)
        }
    } catch {}
}

Write-Host "Done. WinCompositorGuard $($release.tag_name) is active in the system tray (check the ^ overflow menu if hidden) and will start automatically at logon."
