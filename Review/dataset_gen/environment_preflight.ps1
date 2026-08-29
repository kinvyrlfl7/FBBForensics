[CmdletBinding()]
param(
    [string] $SourceRoot = 'E:\2026년도_Counter_anti-forensics_to_hidden_areas_in_removable_media\FBBForensics_v2\cpp',
    [string] $V2Root = 'C:\Test_Images\V2',
    [string] $V3Root = 'C:\Test_Images\V3',
    [string] $OriginalRoot = 'E:\Codex\Projects\ShowcaseQt\FileCarving_TestImages\Original_Files',
    [string] $E1Summary = 'E:\Codex\Projects\ShowcaseQt\Review\dataset_gen\out\E1_real\results\summary.json',
    [string] $OutFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-CommandPath([string] $Name) {
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($null -eq $command) { return $null }
    return $command.Source
}

function Get-FileCount([string] $Path, [string] $Filter) {
    if (-not (Test-Path -LiteralPath $Path)) { return 0 }
    return @(Get-ChildItem -LiteralPath $Path -File -Filter $Filter -ErrorAction SilentlyContinue).Count
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$commands = 'mmls', 'fls', 'icat', 'photorec', 'scalpel', 'ewfacquire', 'ewfverify', 'ewfinfo'
$commandStatus = foreach ($command in $commands) {
    [ordered]@{ name = $command; path = Get-CommandPath $command }
}

$report = [ordered]@{
    generated_at_utc = [DateTime]::UtcNow.ToString('o')
    mode = 'read-only preflight'
    paths = [ordered]@{
        source_root = @{ path = $SourceRoot; exists = (Test-Path -LiteralPath $SourceRoot) }
        e1_summary = @{ path = $E1Summary; exists = (Test-Path -LiteralPath $E1Summary) }
        v2_root = @{ path = $V2Root; exists = (Test-Path -LiteralPath $V2Root); e01_count = Get-FileCount $V2Root '*.E01' }
        v3_root = @{ path = $V3Root; exists = (Test-Path -LiteralPath $V3Root); e01_count = Get-FileCount $V3Root '*.E01' }
        original_root = @{ path = $OriginalRoot; exists = (Test-Path -LiteralPath $OriginalRoot); file_count = if (Test-Path -LiteralPath $OriginalRoot) { @(Get-ChildItem -LiteralPath $OriginalRoot -File -Recurse).Count } else { 0 } }
    }
    source = [ordered]@{
        solution = Test-Path -LiteralPath (Join-Path $SourceRoot 'FBBForensics.sln')
        props = Test-Path -LiteralPath (Join-Path $SourceRoot 'FBBForensics.props')
        benchmark_recorder = Test-Path -LiteralPath (Join-Path $SourceRoot 'src\benchmarkrecorder.cpp')
        e5_harness = Test-Path -LiteralPath (Join-Path $SourceRoot 'tools\e5_param_sweep.cpp')
        e3_harness = Test-Path -LiteralPath (Join-Path $SourceRoot 'tools\e3_hidden_runner.cpp')
    }
    host = [ordered]@{
        elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        physical_disk_count = @(Get-Disk -ErrorAction SilentlyContinue).Count
        qt_msvc2022 = Test-Path -LiteralPath 'C:\Qt\6.10.2\msvc2022_64'
        msbuild = Test-Path -LiteralPath 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe'
    }
    commands = @($commandStatus)
    notes = @(
        'This script performs no disk writes, offline operations, image acquisition, cache clearing, or tool installation.',
        'Physical USB creation and E01 acquisition require a separate elevated, human-confirmed session.'
    )
}

$json = $report | ConvertTo-Json -Depth 6
if ($OutFile) {
    $directory = Split-Path -Parent $OutFile
    if ($directory) { New-Item -ItemType Directory -Force -Path $directory | Out-Null }
    Set-Content -LiteralPath $OutFile -Value $json -Encoding UTF8
} else {
    $json
}
