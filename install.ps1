# One-line installer / updater for WinCompositorGuard.
# See README.md for migration from the legacy task used through v1.1.0.
# Usage:
#   irm https://raw.githubusercontent.com/LoreanXavier/WinCompositorGuard/main/install.ps1 | iex
$ErrorActionPreference = 'Stop'

$repo = 'LoreanXavier/WinCompositorGuard'
Write-Host "Fetching latest release metadata from github.com/$repo..."
$release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers @{ 'User-Agent' = 'WinCompositorGuard-Installer' }
if ($release.tag_name -notmatch '\Av?([0-9]+\.[0-9]+\.[0-9]+)\z' -or [version]$Matches[1] -le [version]'1.1.0') {
    throw "Release $($release.tag_name) is ineligible for protected setup. Use a protected release newer than v1.1.0 or build the updated source."
}

$asset = $release.assets | Where-Object { $_.name -eq 'WinCompositorGuard.exe' } | Select-Object -First 1
$sumAsset = $release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1
if (-not $asset -or -not $sumAsset) {
    throw "Release $($release.tag_name) must contain WinCompositorGuard.exe and SHA256SUMS.txt."
}
$assetBase = "https://github.com/$repo/releases/download/$($release.tag_name)"
if ($asset.browser_download_url -cne "$assetBase/WinCompositorGuard.exe" -or
    $sumAsset.browser_download_url -cne "$assetBase/SHA256SUMS.txt") {
    throw 'The release asset URLs must point to the named assets of the selected GitHub release.'
}
$sumResponse = Invoke-WebRequest -Uri $sumAsset.browser_download_url -UseBasicParsing
$sums = if ($sumResponse.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($sumResponse.Content) } else { [string]$sumResponse.Content }
$hashes = [regex]::Matches($sums, '(?im)^([0-9a-f]{64})[ \t]+\*?WinCompositorGuard\.exe[ \t]*\r?$')
if ($hashes.Count -ne 1) {
    throw 'SHA256SUMS.txt must contain exactly one SHA256 for WinCompositorGuard.exe.'
}
$expected = $hashes[0].Groups[1].Value

# Hold each directory open without delete sharing and reject reparse points before
# descending. Keep the executable open read-only from hashing to the end of setup.
if (-not ('WinCompositorGuardSetup.Staging' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WinCompositorGuardSetup {
    public static class Staging {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind,
            out ulong tag, uint size);

        private static SafeFileHandle Pin(string path, uint access, uint share, uint flags, uint attributes) {
            const uint OpenExisting = 3, OpenReparsePoint = 0x00200000;
            SafeFileHandle handle = CreateFile(path, access, share, IntPtr.Zero, OpenExisting,
                flags | OpenReparsePoint, IntPtr.Zero);
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            ulong tag;
            // FileAttributeTagInfo has the attributes followed by the reparse tag.
            if (GetFileInformationByHandleEx(handle, 9, out tag, 8) && (tag & 0x410) == attributes) {
                return handle;
            }
            handle.Dispose();
            throw new IOException("Setup needs a regular file or directory: " + path);
        }

        public static SafeFileHandle PinDirectory(string path) {
            // FILE_LIST_DIRECTORY, share read/write, FILE_FLAG_BACKUP_SEMANTICS.
            return Pin(path, 1, 3, 0x02000000, 0x10);
        }

        public static FileStream OpenImage(string path) {
            // GENERIC_READ, share read only.
            return new FileStream(Pin(path, 0x80000000, 1, 0, 0), FileAccess.Read);
        }
    }
}
"@
}

$staging = [IO.DirectoryInfo]::new([IO.Path]::GetFullPath([IO.Path]::GetTempPath()))
if ($staging.Root.Name -notmatch '^[A-Za-z]:\\$' -or [IO.DriveInfo]::new($staging.Root.Name).DriveType -ne 'Fixed') {
    throw 'Setup needs a local temporary directory on a fixed drive.'
}
$directories = [Collections.Generic.Stack[string]]::new()
for ($dir = $staging; $null -ne $dir; $dir = $dir.Parent) { $directories.Push($dir.FullName) }
$pins = [Collections.Generic.List[IDisposable]]::new()
$imageLock = $null
$tempExe = Join-Path $staging.FullName ("WinCompositorGuard-setup-{0:N}.exe" -f [Guid]::NewGuid())
$created = $false
try {
    foreach ($directory in $directories) {
        $pins.Add([WinCompositorGuardSetup.Staging]::PinDirectory($directory))
    }

    Write-Host "Downloading WinCompositorGuard $($release.tag_name)..."
    $download = Invoke-WebRequest -Uri $asset.browser_download_url -UseBasicParsing
    $writer = [IO.File]::Open($tempExe, 'CreateNew', 'Write', 'None')
    $created = $true
    try {
        $download.RawContentStream.CopyTo($writer)
    } finally {
        $writer.Dispose()
    }

    $imageLock = [WinCompositorGuardSetup.Staging]::OpenImage($tempExe)
    $actual = (Get-FileHash -InputStream $imageLock -Algorithm SHA256).Hash
    if ($actual -ne $expected) {
        throw "SHA256 mismatch for WinCompositorGuard.exe. Expected $expected, got $actual."
    }

    Write-Host 'SHA256 verified. Installing the protected logon task...'
    $p = Start-Process -FilePath $tempExe -WorkingDirectory ([Environment]::SystemDirectory) -ArgumentList '--install' -Verb RunAs -Wait -PassThru
    if ($p.ExitCode -ne 0) {
        switch ($p.ExitCode) {
            2 { throw 'A release without a compatible shutdown channel is running. Disable the legacy WinCompositorGuard task in Task Scheduler, reboot, then retry.' }
            3 { throw 'The previous instance stopped before completing the handoff. Reboot before retrying setup.' }
            4 { throw 'Setup could not obtain maintenance access or confirm shutdown. Wait for other maintenance to finish, close any WinCompositorGuard menus or dialogs, then retry.' }
            5 { throw 'Setup could not stage the executable. Check the source and the protected WinCompositorGuard folder in Program Files, then retry.' }
            6 { throw 'Setup could not register the protected logon task. Check Task Scheduler and retry.' }
            7 { throw 'Setup registered the logon task but Task Scheduler did not accept the launch request. Try starting WinCompositorGuard Protected in Task Scheduler.' }
            9 { throw 'Setup could not disable the existing logon tasks or retire the legacy registration. Check Task Scheduler and retry.' }
            10 { throw 'Setup could not remove the failed logon task. Check WinCompositorGuard Protected in Task Scheduler.' }
        }
        throw "WinCompositorGuard --install failed with exit code $($p.ExitCode)."
    }
} finally {
    if ($imageLock) { $imageLock.Dispose() }
    if ($created) {
        try { [IO.File]::Delete($tempExe) } catch { Write-Verbose $_ }
    }
    foreach ($pin in $pins) { $pin.Dispose() }
}

Write-Host "Done. WinCompositorGuard $($release.tag_name) is installed. Task Scheduler accepted the launch request and will start it automatically at logon."
