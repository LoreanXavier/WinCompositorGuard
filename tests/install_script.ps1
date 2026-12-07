$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot '..\install.ps1'
$mock = @{}
$mock.assetName = 'WinCompositorGuard.exe'
$mock.releaseTag = 'v1.0.3'
$mock.checksum = ''
$mock.launches = 0
$mock.exitCode = 0
$mock.bytes = [Text.Encoding]::ASCII.GetBytes('isolated download fixture')

function Invoke-RestMethod {
    param($Uri, $Headers)
    if ($Uri -ne 'https://api.github.com/repos/LoreanXavier/WinCompositorGuard/releases/latest') {
        throw "Unexpected metadata URI $Uri"
    }
    @{
        tag_name = $mock.releaseTag
        assets = @(
            @{ name = $mock.assetName; browser_download_url = 'fixture://image' }
            @{ name = 'SHA256SUMS.txt'; browser_download_url = 'fixture://checksum' }
        )
    }
}

function Invoke-WebRequest {
    param($Uri, [switch]$UseBasicParsing)
    switch ($Uri) {
        'fixture://checksum' { @{ Content = [Text.Encoding]::UTF8.GetBytes($mock.checksum) } }
        'fixture://image' { @{ RawContentStream = [IO.MemoryStream]::new($mock.bytes, $false) } }
        default { throw "Unexpected asset URI $Uri" }
    }
}

function Start-Process {
    param($FilePath, $WorkingDirectory, $ArgumentList, $Verb, [switch]$Wait, [switch]$PassThru)
    ++$mock.launches
    if ($ArgumentList -ne '--install' -or $Verb -ne 'RunAs' -or -not $Wait -or -not $PassThru -or
        $WorkingDirectory -ne [Environment]::SystemDirectory) {
        throw 'Unexpected installer launch arguments.'
    }
    if ([IO.Path]::GetDirectoryName($FilePath) -ne $mock.fixture) { throw 'Unexpected staging path.' }
    try {
        $writer = [IO.File]::Open($FilePath, 'Open', 'Write', 'ReadWrite')
        $writer.Dispose()
        throw 'The verified image was writable at launch.'
    } catch [IO.IOException] {
        # The child would open the image for read/execute while this lock is held.
    }
    @{ ExitCode = $mock.exitCode }
}

function Test-Rejection($message) {
    try {
        & $installer
        throw 'Installer unexpectedly succeeded.'
    } catch {
        if ($_.Exception.Message -notlike $message) { throw }
    }
    if ($mock.launches -ne 0) { throw 'An unverified installer was launched.' }
}

$mock.fixture = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($mock.fixture) | Out-Null
$originalTemp = $env:TEMP
$originalTmp = $env:TMP
try {
    $env:TMP = $env:TEMP = $mock.fixture
    $mock.releaseTag = 'v1.0.2'
    Test-Rejection '*predates the protected installer*'
    $mock.releaseTag = 'v1.0.3'
    $mock.assetName = 'other.exe'
    Test-Rejection '*must contain WinCompositorGuard.exe and SHA256SUMS.txt*'
    $mock.assetName = 'WinCompositorGuard.exe'
    Test-Rejection '*must contain exactly one SHA256*'
    $mock.checksum = ('0' * 64) + '  WinCompositorGuard.exe'
    Test-Rejection '*SHA256 mismatch*'

    $stream = [IO.MemoryStream]::new($mock.bytes, $false)
    try {
        $hash = (Get-FileHash -InputStream $stream).Hash
    } finally {
        $stream.Dispose()
    }
    $mock.checksum = $hash + " *WinCompositorGuard.exe" + [Environment]::NewLine
    Invoke-Expression (Get-Content -LiteralPath $installer -Raw)
    if ($mock.launches -ne 1) { throw 'Expected exactly one verified launch.' }
    if ([IO.Directory]::GetFileSystemEntries($mock.fixture).Length -ne 0) { throw 'Staging files were left behind.' }

    $mock.exitCode = 10
    try {
        & $installer
        throw 'Installer unexpectedly succeeded after a rollback failure.'
    } catch {
        if ($_.Exception.Message -notlike '*could not remove the failed logon task*') { throw }
    }
    if ($mock.launches -ne 2) { throw 'Expected a second verified launch for rollback failure.' }
    if ([IO.Directory]::GetFileSystemEntries($mock.fixture).Length -ne 0) { throw 'Failed setup left staging files.' }
} finally {
    $env:TEMP = $originalTemp
    $env:TMP = $originalTmp
    Get-ChildItem -LiteralPath $mock.fixture -File | Remove-Item -ErrorAction SilentlyContinue
    [IO.Directory]::Delete($mock.fixture)
}
