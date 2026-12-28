<#
.SYNOPSIS
Reproducible comparative CLI performance benchmark: base commit vs. current candidate worktree.

.DESCRIPTION
Builds release `kdft.exe` binaries from BOTH the specified Git base commit and the
current candidate worktree into separate temporary build directories, generates one
shared set of deterministic synthetic fixtures in scratch storage, executes identical
warm-up and interleaved measured CLI runs for both builds, validates correctness and
output equivalence, verifies evidence immutability, and writes bounded JSON and CSV
comparison reports to `-OutputDir`.

Supports `-SelfTest` to run fast StrictMode unit checks (median for 0/1/2/3/4/5 values,
single-run aggregation under StrictMode, and candidate source-digest determinism/exclusions)
without building binaries.

Never modifies the active worktree, real forensic evidence, active cases, saved
outputs, or released executables.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\benchmark-cli-compare.ps1 -SelfTest

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\benchmark-cli-compare.ps1 `
    -BaseCommit 571da8239d90eee2fc8375ef9180ad28a26ba918 `
    -OutputDir "$env:TEMP\kdft-cli-benchmark-final" `
    -WarmupRuns 1 `
    -MeasuredRuns 3
#>
[CmdletBinding()]
param(
    [string]$BaseCommit = '571da8239d90eee2fc8375ef9180ad28a26ba918',
    [string]$WorktreePath = '',
    [string]$OutputDir = '',
    [int]$WarmupRuns = 1,
    [int]$MeasuredRuns = 3,
    [switch]$KeepScratch,
    [switch]$SelfTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($WarmupRuns -lt 0) {
    throw "WarmupRuns must be >= 0 (got $WarmupRuns)"
}
if ($MeasuredRuns -lt 1) {
    throw "MeasuredRuns must be >= 1 (got $MeasuredRuns)"
}

if ([string]::IsNullOrWhiteSpace($WorktreePath)) {
    $WorktreePath = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
} else {
    $WorktreePath = (Resolve-Path $WorktreePath).Path
}

# Exact kernel-tracked PeakWorkingSetSize via psapi.dll (no external dependencies).
if (-not ('KdftWinMemProbe' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class KdftWinMemProbe {
    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_MEMORY_COUNTERS {
        public uint cb;
        public uint PageFaultCount;
        public UIntPtr PeakWorkingSetSize;
        public UIntPtr WorkingSetSize;
        public UIntPtr QuotaPeakPagedPoolUsage;
        public UIntPtr QuotaPagedPoolUsage;
        public UIntPtr QuotaPeakNonPagedPoolUsage;
        public UIntPtr QuotaNonPagedPoolUsage;
        public UIntPtr PagefileUsage;
        public UIntPtr PeakPagefileUsage;
    }
    [DllImport("psapi.dll", SetLastError = true)]
    public static extern bool GetProcessMemoryInfo(IntPtr hProcess, out PROCESS_MEMORY_COUNTERS counters, uint size);
    public static long GetPeakWorkingSetBytes(IntPtr handle) {
        PROCESS_MEMORY_COUNTERS c;
        c.cb = (uint)Marshal.SizeOf(typeof(PROCESS_MEMORY_COUNTERS));
        if (GetProcessMemoryInfo(handle, out c, c.cb)) {
            return (long)c.PeakWorkingSetSize.ToUInt64();
        }
        return -1;
    }
}
"@
}

Add-Type -AssemblyName System.IO.Compression.FileSystem

function Quote-WinArg([string]$Arg) {
    if ($Arg -eq '') { return '""' }
    if ($Arg -notmatch '[\s"]') { return $Arg }
    $escaped = $Arg -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}

function Get-BytesSha256Hex([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
        return ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Get-Utf8Sha256Hex([string]$Text) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    return Get-BytesSha256Hex $bytes
}

function Get-GitOutputBytes {
    param(
        [string]$RepoRoot,
        [string[]]$GitArgs
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'git'
    $allArgs = @('-C', $RepoRoot) + @($GitArgs)
    $psi.Arguments = ((@($allArgs | ForEach-Object { Quote-WinArg $_ })) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    $ms = New-Object System.IO.MemoryStream
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.StandardOutput.BaseStream.CopyTo($ms)
    $proc.WaitForExit()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    $exitCode = $proc.ExitCode
    $proc.Dispose()

    if ($exitCode -ne 0) {
        $ms.Dispose()
        throw "git $($GitArgs -join ' ') failed (exit $exitCode): $stderr"
    }
    $bytes = $ms.ToArray()
    $ms.Dispose()
    return ,$bytes
}

function Test-ExcludedCandidatePath {
    param(
        [string]$RelPath,
        [string]$ExcludedRelPrefix
    )
    $norm = ($RelPath -replace '\\', '/').TrimStart('/')
    if ([string]::IsNullOrWhiteSpace($norm)) { return $true }
    if ($norm -eq '.git' -or $norm.StartsWith('.git/')) { return $true }
    if ($norm -eq 'target' -or $norm.StartsWith('target/')) { return $true }
    if ($norm -match '^target-[^/]+(/|$)') { return $true }
    if ($norm -match '^release-staging[^/]*(/|$)') { return $true }
    if (-not [string]::IsNullOrWhiteSpace($ExcludedRelPrefix)) {
        if ($norm -eq $ExcludedRelPrefix -or $norm.StartsWith("$ExcludedRelPrefix/")) {
            return $true
        }
    }
    return $false
}

function Get-CandidateSourceIdentity {
    param(
        [string]$RepoRoot,
        [string]$OutputDirPath = ''
    )
    $headSha = (git -C $RepoRoot rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw "git rev-parse HEAD failed in $RepoRoot" }
    $branch = (git -C $RepoRoot rev-parse --abbrev-ref HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw "git rev-parse --abbrev-ref HEAD failed in $RepoRoot" }

    $excludedRelPrefix = ''
    if (-not [string]::IsNullOrWhiteSpace($OutputDirPath)) {
        $repoNorm = ($RepoRoot.TrimEnd('\', '/') + '\')
        $outNorm = $OutputDirPath.TrimEnd('\', '/')
        if ($outNorm.StartsWith($repoNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
            $excludedRelPrefix = ($outNorm.Substring($repoNorm.Length) -replace '\\', '/').Trim('/')
        }
    }

    # Exact tracked diff bytes vs HEAD (read-only, never stages or modifies anything).
    $diffBytes = Get-GitOutputBytes -RepoRoot $RepoRoot -GitArgs @('diff', 'HEAD', '--binary')
    $trackedDiffSha256 = Get-BytesSha256Hex $diffBytes
    $trackedChangedFiles = @((git -C $RepoRoot diff --name-only HEAD) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

    # Deterministic untracked source manifest (excluding .git, target, target-*, release-staging*, and OutputDir).
    $rawUntracked = @((git -C $RepoRoot ls-files --others --exclude-standard) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $filteredUntracked = @(
        $rawUntracked |
        Where-Object { -not (Test-ExcludedCandidatePath -RelPath $_ -ExcludedRelPrefix $excludedRelPrefix) } |
        Sort-Object { $_.ToLowerInvariant() }, { $_ }
    )

    $manifestLines = New-Object System.Collections.Generic.List[string]
    foreach ($rel in $filteredUntracked) {
        $normRel = ($rel -replace '\\', '/').TrimStart('/')
        $fullPath = Join-Path $RepoRoot ($normRel -replace '/', '\')
        if (Test-Path -LiteralPath $fullPath -PathType Leaf) {
            $fileHash = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $manifestLines.Add("$fileHash  $normRel")
        }
    }
    $manifestText = if ($manifestLines.Count -gt 0) { ($manifestLines.ToArray() -join "`n") + "`n" } else { '' }
    $untrackedManifestSha256 = Get-Utf8Sha256Hex $manifestText

    $isDirty = ($trackedChangedFiles.Count -gt 0) -or ($manifestLines.Count -gt 0)
    $combinedInput = "head=$headSha`ndirty=$($isDirty.ToString().ToLowerInvariant())`ntracked_diff_sha256=$trackedDiffSha256`nuntracked_manifest_sha256=$untrackedManifestSha256`n"
    $sourceDigest = Get-Utf8Sha256Hex $combinedInput
    $shortHead = $headSha.Substring(0, [Math]::Min(12, $headSha.Length))
    $shortDigest = $sourceDigest.Substring(0, 16)
    $identityLabel = if ($isDirty) {
        "uncommitted-worktree:$shortHead+src:$shortDigest"
    } else {
        "clean-commit:$shortHead"
    }

    return [PSCustomObject]@{
        candidate_head_sha                  = $headSha
        candidate_branch                    = $branch
        candidate_dirty                     = $isDirty
        candidate_tracked_changed_count     = $trackedChangedFiles.Count
        candidate_tracked_diff_sha256       = $trackedDiffSha256
        candidate_untracked_source_count    = $manifestLines.Count
        candidate_untracked_manifest_sha256 = $untrackedManifestSha256
        candidate_source_digest             = $sourceDigest
        candidate_identity                  = $identityLabel
        excluded_patterns                   = @('.git/', 'target/', 'target-*/', 'release-staging*/', $excludedRelPrefix) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }
}

function Invoke-ProcessMeasured {
    param(
        [string]$FilePath,
        [string[]]$Arguments
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = ((@($Arguments | ForEach-Object { Quote-WinArg $_ })) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $sw.Stop()

    $peakBytes = [KdftWinMemProbe]::GetPeakWorkingSetBytes($proc.Handle)
    $exitCode = $proc.ExitCode
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    $proc.Dispose()

    return [PSCustomObject]@{
        ExitCode        = $exitCode
        ElapsedMs       = [int64]$sw.ElapsedMilliseconds
        PeakMemoryBytes = [int64]$peakBytes
        Stdout          = $stdout
        Stderr          = $stderr
    }
}

function Get-TreeSha256Map([string]$RootPath) {
    $map = [ordered]@{}
    if (Test-Path $RootPath -PathType Leaf) {
        $map[(Split-Path $RootPath -Leaf)] = (Get-FileHash -Path $RootPath -Algorithm SHA256).Hash
        return $map
    }
    $files = @(Get-ChildItem -Path $RootPath -Recurse -File | Sort-Object FullName)
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($RootPath.Length).TrimStart('\', '/') -replace '\\', '/'
        $map[$rel] = (Get-FileHash -Path $f.FullName -Algorithm SHA256).Hash
    }
    return $map
}

function Get-Median {
    param(
        [AllowEmptyCollection()]
        [double[]]$Values
    )
    $sorted = @($Values | Sort-Object)
    $n = $sorted.Count
    if ($n -eq 0) { return 0.0 }
    if (($n % 2) -eq 1) {
        return [double]$sorted[[int](($n - 1) / 2)]
    }
    $mid = [int]($n / 2)
    return ([double]$sorted[$mid - 1] + [double]$sorted[$mid]) / 2.0
}

function Get-DbTotalBytes([string]$CasePath) {
    $total = [int64]0
    foreach ($p in @($CasePath, "$CasePath-wal", "$CasePath-shm")) {
        if (Test-Path $p) {
            $total += (Get-Item $p).Length
        }
    }
    return $total
}

function Strip-DanglingVendoredExamples([string]$RepoRoot) {
    $patched = @()
    $ntfsToml = Join-Path $RepoRoot 'crates\ntfs-vendored\Cargo.toml'
    $ntfsExample = Join-Path $RepoRoot 'crates\ntfs-vendored\examples\ntfs-shell.rs'
    if ((Test-Path $ntfsToml) -and (-not (Test-Path $ntfsExample))) {
        $raw = Get-Content -Path $ntfsToml -Raw
        $new = [regex]::Replace($raw, "(?ms)\r?\n\[\[example\]\]\r?\nname\s*=\s*""ntfs-shell""\r?\nrequired-features\s*=\s*\[""time""\]\r?\n", "`r`n")
        if ($new -ne $raw) {
            Set-Content -Path $ntfsToml -Value $new -NoNewline
            $patched += 'crates/ntfs-vendored/Cargo.toml (removed dangling [[example]] ntfs-shell)'
        }
    }
    $vmdkToml = Join-Path $RepoRoot 'crates\vmdk-vendored\Cargo.toml'
    $vmdkExample = Join-Path $RepoRoot 'crates\vmdk-vendored\examples\emit_fixture.rs'
    if ((Test-Path $vmdkToml) -and (-not (Test-Path $vmdkExample))) {
        $raw = Get-Content -Path $vmdkToml -Raw
        $new = [regex]::Replace($raw, "(?ms)\r?\n\[\[example\]\]\r?\nname\s*=\s*""emit_fixture""\r?\npath\s*=\s*""examples/emit_fixture\.rs""\r?\nrequired-features\s*=\s*\[""test-helpers""\]\r?\n", "`r`n")
        if ($new -ne $raw) {
            Set-Content -Path $vmdkToml -Value $new -NoNewline
            $patched += 'crates/vmdk-vendored/Cargo.toml (removed dangling [[example]] emit_fixture)'
        }
    }
    return ,$patched
}

function Build-ScenarioComparison {
    param(
        [PSCustomObject]$Scenario,
        [string]$ResolvedBaseSha,
        [PSCustomObject]$CandidateIdentity,
        [object[]]$BaseRuns,
        [object[]]$CandRuns
    )
    $baseRunsArr = @($BaseRuns)
    $candRunsArr = @($CandRuns)
    if ($baseRunsArr.Count -eq 0 -or $candRunsArr.Count -eq 0) {
        throw "Build-ScenarioComparison requires at least one baseline and one candidate run"
    }

    $baseWalls = @($baseRunsArr | ForEach-Object { [double]$_.wall_ms })
    $candWalls = @($candRunsArr | ForEach-Object { [double]$_.wall_ms })
    $baseMedian = Get-Median -Values $baseWalls
    $candMedian = Get-Median -Values $candWalls
    $diffMs = [math]::Round($candMedian - $baseMedian, 1)
    $diffPct = if ($baseMedian -gt 0) { [math]::Round((($candMedian - $baseMedian) / $baseMedian) * 100.0, 1) } else { 0.0 }
    $speedup = if ($candMedian -gt 0) { [math]::Round($baseMedian / $candMedian, 2) } else { 0.0 }

    $basePeakVals = @($baseRunsArr | ForEach-Object { [double]$_.peak_memory_mib })
    $candPeakVals = @($candRunsArr | ForEach-Object { [double]$_.peak_memory_mib })
    $baseRowsVals = @($baseRunsArr | ForEach-Object { [double]$_.rows_per_sec })
    $candRowsVals = @($candRunsArr | ForEach-Object { [double]$_.rows_per_sec })

    $basePeakMedian = [math]::Round((Get-Median -Values $basePeakVals), 2)
    $candPeakMedian = [math]::Round((Get-Median -Values $candPeakVals), 2)
    $baseRowsSec = [math]::Round((Get-Median -Values $baseRowsVals), 1)
    $candRowsSec = [math]::Round((Get-Median -Values $candRowsVals), 1)

    $b0 = $baseRunsArr[0]
    $c0 = $candRunsArr[0]
    $mismatches = @()
    foreach ($field in @(
        'terminal_status', 'entries_indexed',
        'total_candidates_discovered', 'total_candidates_completed',
        'total_candidates_partial', 'total_candidates_failed',
        'total_candidates_skipped', 'total_rows_produced', 'total_bytes_read',
        'lvm_coordinates_honest'
    )) {
        if ($b0.$field -ne $c0.$field) {
            $mismatches += "$field mismatch: baseline=$($b0.$field) vs candidate=$($c0.$field)"
        }
    }
    if (-not $c0.lvm_coordinates_honest) {
        $mismatches += "candidate LVM logical volume metadata did not preserve truthful parent partition coordinates"
    }

    $stageComp = @()
    $b0Stages = @($b0.stages)
    $c0Stages = @($c0.stages)
    $stageNames = @($b0Stages | ForEach-Object { $_.processor_name })
    foreach ($sn in $stageNames) {
        $bStageElapsed = @($baseRunsArr | ForEach-Object {
            $st = @($_.stages | Where-Object { $_.processor_name -eq $sn }) | Select-Object -First 1
            if ($null -ne $st) { [double]$st.elapsed_ms } else { 0.0 }
        })
        $cStageElapsed = @($candRunsArr | ForEach-Object {
            $st = @($_.stages | Where-Object { $_.processor_name -eq $sn }) | Select-Object -First 1
            if ($null -ne $st) { [double]$st.elapsed_ms } else { 0.0 }
        })
        $bs0 = @($b0Stages | Where-Object { $_.processor_name -eq $sn }) | Select-Object -First 1
        $cs0 = @($c0Stages | Where-Object { $_.processor_name -eq $sn }) | Select-Object -First 1
        if ($null -eq $cs0) {
            $mismatches += "missing stage $sn in candidate"
            continue
        }
        if ($bs0.rows_produced -ne $cs0.rows_produced -or $bs0.candidates_discovered -ne $cs0.candidates_discovered -or $bs0.candidates_failed -ne $cs0.candidates_failed -or $bs0.candidates_skipped -ne $cs0.candidates_skipped) {
            $mismatches += "stage $sn mismatch: base(rows=$($bs0.rows_produced),disc=$($bs0.candidates_discovered),fail=$($bs0.candidates_failed),skip=$($bs0.candidates_skipped)) vs cand(rows=$($cs0.rows_produced),disc=$($cs0.candidates_discovered),fail=$($cs0.candidates_failed),skip=$($cs0.candidates_skipped))"
        }
        $bm = Get-Median -Values $bStageElapsed
        $cm = Get-Median -Values $cStageElapsed
        $sd = [math]::Round($cm - $bm, 1)
        $sp = if ($bm -gt 0) { [math]::Round((($cm - $bm) / $bm) * 100.0, 1) } else { 0.0 }
        $stageComp += [PSCustomObject]@{
            processor_name        = $sn
            baseline_median_ms    = $bm
            candidate_median_ms   = $cm
            diff_ms               = $sd
            diff_pct              = $sp
            candidates_discovered = $cs0.candidates_discovered
            candidates_completed  = $cs0.candidates_completed
            candidates_failed     = $cs0.candidates_failed
            candidates_skipped    = $cs0.candidates_skipped
            rows_produced         = $cs0.rows_produced
            bytes_read            = $cs0.bytes_read
        }
    }

    $eqPass = (@($mismatches).Count -eq 0)
    return [PSCustomObject]@{
        scenario                            = $Scenario.name
        evidence_kind                       = $Scenario.kind
        preset                              = $Scenario.preset
        baseline_commit_sha                 = $ResolvedBaseSha
        candidate_head_sha                  = $CandidateIdentity.candidate_head_sha
        candidate_dirty                     = $CandidateIdentity.candidate_dirty
        candidate_tracked_diff_sha256       = $CandidateIdentity.candidate_tracked_diff_sha256
        candidate_untracked_manifest_sha256 = $CandidateIdentity.candidate_untracked_manifest_sha256
        candidate_source_digest             = $CandidateIdentity.candidate_source_digest
        candidate_identity                  = $CandidateIdentity.candidate_identity
        baseline_median_ms                  = $baseMedian
        baseline_runs_ms                    = @($baseWalls | ForEach-Object { [int64]$_ })
        candidate_median_ms                 = $candMedian
        candidate_runs_ms                   = @($candWalls | ForEach-Object { [int64]$_ })
        diff_ms                             = $diffMs
        diff_pct                            = $diffPct
        speedup_factor                      = $speedup
        baseline_rows_per_sec               = $baseRowsSec
        candidate_rows_per_sec              = $candRowsSec
        baseline_peak_memory_mib            = $basePeakMedian
        candidate_peak_memory_mib           = $candPeakMedian
        baseline_case_db_bytes              = $b0.case_db_bytes
        candidate_case_db_bytes             = $c0.case_db_bytes
        terminal_status                     = $c0.terminal_status
        entries_indexed                     = $c0.entries_indexed
        total_candidates_discovered         = $c0.total_candidates_discovered
        total_candidates_completed          = $c0.total_candidates_completed
        total_candidates_failed             = $c0.total_candidates_failed
        total_candidates_skipped            = $c0.total_candidates_skipped
        total_rows_produced                 = $c0.total_rows_produced
        total_bytes_read                    = $c0.total_bytes_read
        equivalence_passed                  = $eqPass
        equivalence_mismatches              = @($mismatches)
        stages                              = @($stageComp)
    }
}

function Invoke-SelfTest([string]$RepoRoot) {
    Write-Output "=== KDFT Benchmark Script Self-Test (StrictMode Latest) ==="
    $assertEq = {
        param($Actual, $Expected, $Label)
        if ($Actual -ne $Expected) {
            throw "Self-test assertion failed [$Label]: expected '$Expected', got '$Actual'"
        }
    }

    # 1. Get-Median: 0, 1, 2, 3, 4 (even), 5 (odd) values
    & $assertEq (Get-Median -Values @()) 0.0 'median(empty)'
    & $assertEq (Get-Median -Values @(42.0)) 42.0 'median(1 value)'
    & $assertEq (Get-Median -Values @(10.0, 20.0)) 15.0 'median(2 sorted values)'
    & $assertEq (Get-Median -Values @(20.0, 10.0)) 15.0 'median(2 unsorted values)'
    & $assertEq (Get-Median -Values @(30.0, 10.0, 20.0)) 20.0 'median(3 values odd)'
    & $assertEq (Get-Median -Values @(40.0, 10.0, 30.0, 20.0)) 25.0 'median(4 values even)'
    & $assertEq (Get-Median -Values @(50.0, 10.0, 40.0, 20.0, 30.0)) 30.0 'median(5 values odd)'

    # 2. Single measured run (1 run, 1 stage) aggregation under StrictMode Latest
    $singleBase = @(
        [PSCustomObject]@{
            wall_ms = 1200; peak_memory_mib = 11.5; rows_per_sec = 2000.0; case_db_bytes = 4096
            terminal_status = 'completed'; entries_indexed = 100
            total_candidates_discovered = 100; total_candidates_completed = 100
            total_candidates_partial = 0; total_candidates_failed = 0; total_candidates_skipped = 0
            total_rows_produced = 100; total_bytes_read = 0; lvm_coordinates_honest = $true
            stages = @([PSCustomObject]@{
                processor_name = 'filesystem_inventory'; elapsed_ms = 1150
                candidates_discovered = 100; candidates_completed = 100
                candidates_failed = 0; candidates_skipped = 0; rows_produced = 100; bytes_read = 0
            })
        }
    )
    $singleCand = @(
        [PSCustomObject]@{
            wall_ms = 800; peak_memory_mib = 11.6; rows_per_sec = 3000.0; case_db_bytes = 4096
            terminal_status = 'completed'; entries_indexed = 100
            total_candidates_discovered = 100; total_candidates_completed = 100
            total_candidates_partial = 0; total_candidates_failed = 0; total_candidates_skipped = 0
            total_rows_produced = 100; total_bytes_read = 0; lvm_coordinates_honest = $true
            stages = @([PSCustomObject]@{
                processor_name = 'filesystem_inventory'; elapsed_ms = 750
                candidates_discovered = 100; candidates_completed = 100
                candidates_failed = 0; candidates_skipped = 0; rows_produced = 100; bytes_read = 0
            })
        }
    )
    $identA = Get-CandidateSourceIdentity -RepoRoot $RepoRoot
    $identB = Get-CandidateSourceIdentity -RepoRoot $RepoRoot
    & $assertEq $identA.candidate_source_digest $identB.candidate_source_digest 'candidate digest determinism'
    & $assertEq (Test-ExcludedCandidatePath -RelPath 'target-review/debug/kdft.exe' -ExcludedRelPrefix '') $true 'exclude target-review'
    & $assertEq (Test-ExcludedCandidatePath -RelPath 'target/release/kdft.exe' -ExcludedRelPrefix '') $true 'exclude target'
    & $assertEq (Test-ExcludedCandidatePath -RelPath '.git/HEAD' -ExcludedRelPrefix '') $true 'exclude .git'
    & $assertEq (Test-ExcludedCandidatePath -RelPath 'scripts/benchmark-cli-compare.ps1' -ExcludedRelPrefix '') $false 'include source script'

    $comp = Build-ScenarioComparison `
        -Scenario ([PSCustomObject]@{ name = 'selftest_single'; kind = 'folder'; preset = 'filesystem-metadata-only' }) `
        -ResolvedBaseSha $identA.candidate_head_sha `
        -CandidateIdentity $identA `
        -BaseRuns $singleBase `
        -CandRuns $singleCand
    & $assertEq $comp.baseline_median_ms 1200.0 '1-run base median'
    & $assertEq $comp.candidate_median_ms 800.0 '1-run cand median'
    & $assertEq $comp.diff_ms -400.0 '1-run diff_ms'
    & $assertEq $comp.equivalence_passed $true '1-run eq pass'
    & $assertEq (@($comp.baseline_runs_ms).Count) 1 '1-run base array count'
    & $assertEq (@($comp.stages).Count) 1 '1-stage array count'

    # Ensure JSON conversion of single-run comparison succeeds cleanly
    $null = $comp | ConvertTo-Json -Depth 8

    Write-Output ("Candidate identity : {0}" -f $identA.candidate_identity)
    Write-Output ("Candidate digest   : {0}" -f $identA.candidate_source_digest)
    Write-Output "SELF-TEST PASSED (0/1/2/3/4/5 medians, 1-run StrictMode aggregation, source-digest exclusions)."
}

if ($SelfTest) {
    Invoke-SelfTest -RepoRoot $WorktreePath
    exit 0
}

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $env:TEMP ("kdft-cli-compare-report-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$OutputDir = (Resolve-Path $OutputDir).Path

function Invoke-CliBenchmarkRun {
    param(
        [string]$BinaryPath,
        [string]$BuildLabel,
        [string]$CaseDir,
        [string]$ScenarioName,
        [string]$EvidencePath,
        [string]$EvidenceKind,
        [string]$Preset,
        [string]$RunTag
    )
    $casePath = Join-Path $CaseDir ("{0}_{1}_{2}_{3}.kdft" -f $BuildLabel, $ScenarioName, $Preset, $RunTag)
    if (Test-Path $casePath) { Remove-Item -Path $casePath -Force }

    $createRes = Invoke-ProcessMeasured -FilePath $BinaryPath -Arguments @(
        'case', 'create', '--case', $casePath, '--name', "Bench-$BuildLabel-$ScenarioName", '--json'
    )
    if ($createRes.ExitCode -ne 0) {
        throw "[$BuildLabel] case create failed (exit $($createRes.ExitCode)): $($createRes.Stderr)"
    }

    $addRes = Invoke-ProcessMeasured -FilePath $BinaryPath -Arguments @(
        'evidence', 'add', '--case', $casePath, '--path', $EvidencePath, '--kind', $EvidenceKind, '--json'
    )
    if ($addRes.ExitCode -ne 0) {
        throw "[$BuildLabel] evidence add failed (exit $($addRes.ExitCode)): $($addRes.Stderr)"
    }
    $addObj = $addRes.Stdout | ConvertFrom-Json
    $evId = [string]$addObj.evidence_id

    # Measure full CLI processing orchestration (process spawn + engine + JSON output).
    $procRes = Invoke-ProcessMeasured -FilePath $BinaryPath -Arguments @(
        'evidence', 'process', '--case', $casePath, '--evidence-id', $evId, '--preset', $Preset, '--json'
    )
    $validExit = if ($BuildLabel -eq 'baseline') { $procRes.ExitCode -eq 0 } else { $procRes.ExitCode -in @(0, 3) }
    if (-not $validExit) {
        throw "[$BuildLabel] evidence process failed ($ScenarioName/$Preset, exit $($procRes.ExitCode)): $($procRes.Stderr)"
    }

    # Verify JSON stdout purity (no progress noise mixed into JSON).
    try {
        $procObj = $procRes.Stdout | ConvertFrom-Json
    } catch {
        throw "[$BuildLabel] evidence process stdout was not valid JSON ($ScenarioName/$Preset): $($_.Exception.Message)"
    }

    $perfRes = Invoke-ProcessMeasured -FilePath $BinaryPath -Arguments @(
        'evidence', 'perf-summary', '--case', $casePath, '--job-id', ([string]$procObj.job_id), '--json'
    )
    if ($perfRes.ExitCode -ne 0) {
        throw "[$BuildLabel] evidence perf-summary failed ($ScenarioName/$Preset, exit $($perfRes.ExitCode)): $($perfRes.Stderr)"
    }
    $perfObj = $perfRes.Stdout | ConvertFrom-Json

    $lvmCoordinatesHonest = $true
    if ($EvidenceKind -eq 'image') {
        $volRes = Invoke-ProcessMeasured -FilePath $BinaryPath -Arguments @(
            'evidence', 'volumes', '--case', $casePath, '--evidence-id', $evId, '--json'
        )
        if ($volRes.ExitCode -ne 0) {
            throw "[$BuildLabel] evidence volumes failed ($ScenarioName, exit $($volRes.ExitCode)): $($volRes.Stderr)"
        }
        $volObj = $volRes.Stdout | ConvertFrom-Json
        foreach ($v in @($volObj.volumes)) {
            if ($v.role -eq 'lvm_logical_volume') {
                if ($null -eq $v.lvm -or $v.start_offset -ne $v.lvm.parent_partition_start_offset) {
                    $lvmCoordinatesHonest = $false
                }
            }
        }
    }

    $stages = @()
    foreach ($st in @($perfObj.stages)) {
        $stages += [PSCustomObject]@{
            stage_index           = [int]$st.stage_index
            processor_name        = [string]$st.processor_name
            status                = [string]$st.status
            elapsed_ms            = [int64]$st.elapsed_ms
            candidates_discovered = [int]$st.candidates_discovered
            candidates_completed  = [int]$st.candidates_completed
            candidates_partial    = [int]$st.candidates_partial
            candidates_failed     = [int]$st.candidates_failed
            candidates_skipped    = [int]$st.candidates_skipped
            rows_produced         = [int]$st.rows_produced
            bytes_read            = [int64]$st.bytes_read
        }
    }

    $dbBytes = Get-DbTotalBytes $casePath
    $rowsPerSec = if ($procRes.ElapsedMs -gt 0) {
        [math]::Round(([double]$perfObj.total_rows_produced) / ([double]$procRes.ElapsedMs / 1000.0), 1)
    } else { 0.0 }
    $candPerSec = if ($procRes.ElapsedMs -gt 0) {
        [math]::Round(([double]$perfObj.total_candidates_discovered) / ([double]$procRes.ElapsedMs / 1000.0), 1)
    } else { 0.0 }

    # Clean up the temporary case file immediately to bound disk usage.
    foreach ($p in @($casePath, "$casePath-wal", "$casePath-shm", "$casePath.joblock", "$casePath.joblock.owner.json")) {
        if (Test-Path $p) { Remove-Item -Path $p -Force -ErrorAction SilentlyContinue }
    }

    return [PSCustomObject]@{
        run_tag                     = $RunTag
        exit_code                   = [int]$procRes.ExitCode
        wall_ms                     = [int64]$procRes.ElapsedMs
        engine_total_elapsed_ms     = [int64]$perfObj.total_elapsed_ms
        peak_memory_bytes           = [int64]$procRes.PeakMemoryBytes
        peak_memory_mib             = [math]::Round($procRes.PeakMemoryBytes / 1MB, 2)
        case_db_bytes               = [int64]$dbBytes
        terminal_status             = [string]$procObj.status
        entries_indexed             = [int]$procObj.entries_indexed
        total_candidates_discovered = [int]$perfObj.total_candidates_discovered
        total_candidates_completed  = [int]$perfObj.total_candidates_completed
        total_candidates_partial    = [int]$perfObj.total_candidates_partial
        total_candidates_failed     = [int]$perfObj.total_candidates_failed
        total_candidates_skipped    = [int]$perfObj.total_candidates_skipped
        total_rows_produced         = [int]$perfObj.total_rows_produced
        total_bytes_read            = [int64]$perfObj.total_bytes_read
        rows_per_sec                = $rowsPerSec
        candidates_per_sec          = $candPerSec
        lvm_coordinates_honest      = $lvmCoordinatesHonest
        stages                      = @($stages)
    }
}

$scratchRoot = Join-Path $env:TEMP ("kdft-cli-compare-work-" + [guid]::NewGuid().ToString('N').Substring(0, 12))
New-Item -ItemType Directory -Path $scratchRoot -Force | Out-Null

try {
    $resolvedBaseSha = (git -C $WorktreePath rev-parse --verify $BaseCommit).Trim()
    if ($LASTEXITCODE -ne 0) { throw "Failed to resolve BaseCommit '$BaseCommit'" }
    $candIdent = Get-CandidateSourceIdentity -RepoRoot $WorktreePath -OutputDirPath $OutputDir
    $rustcVersion = (& rustc --version).Trim()
    $cpuName = try { (Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name).Trim() } catch { $env:PROCESSOR_IDENTIFIER }
    $osCaption = try { (Get-CimInstance Win32_OperatingSystem | Select-Object -First 1 -ExpandProperty Caption).Trim() } catch { [System.Environment]::OSVersion.VersionString }

    $runPolicy = if ($WarmupRuns -eq 0) {
        "cold (0 warmup runs; $MeasuredRuns interleaved measured run(s))"
    } else {
        "warm ($WarmupRuns warmup run(s) discarded per build/scenario; $MeasuredRuns interleaved measured run(s))"
    }

    Write-Output "=== KDFT CLI Comparative Benchmark ==="
    Write-Output "Baseline commit   : $resolvedBaseSha"
    Write-Output "Candidate worktree: $WorktreePath (branch=$($candIdent.candidate_branch))"
    Write-Output "Candidate HEAD    : $($candIdent.candidate_head_sha) (dirty=$($candIdent.candidate_dirty))"
    Write-Output "Candidate identity: $($candIdent.candidate_identity)"
    Write-Output "Candidate digest  : $($candIdent.candidate_source_digest)"
    Write-Output "  Tracked diff SHA: $($candIdent.candidate_tracked_diff_sha256) ($($candIdent.candidate_tracked_changed_count) modified tracked file(s))"
    Write-Output "  Untracked SHA   : $($candIdent.candidate_untracked_manifest_sha256) ($($candIdent.candidate_untracked_source_count) untracked source file(s))"
    Write-Output "Scratch workdir   : $scratchRoot"
    Write-Output "Output dir        : $OutputDir"
    Write-Output "Run policy        : $runPolicy"

    # 1. Extract untouched base commit into a temporary directory via git archive (no worktree side effects).
    $baseZip = Join-Path $scratchRoot 'base.zip'
    $baseSrcDir = Join-Path $scratchRoot 'base-src'
    $baseTargetDir = Join-Path $scratchRoot 'target-baseline'
    $candTargetDir = Join-Path $scratchRoot 'target-candidate'
    $fixturesDir = Join-Path $scratchRoot 'fixtures'
    $casesDir = Join-Path $scratchRoot 'cases'
    New-Item -ItemType Directory -Path $baseSrcDir, $baseTargetDir, $candTargetDir, $fixturesDir, $casesDir -Force | Out-Null

    Write-Output "[1/5] Exporting base commit $resolvedBaseSha via git archive..."
    git -C $WorktreePath archive --format=zip --output $baseZip $resolvedBaseSha
    if ($LASTEXITCODE -ne 0) { throw "git archive failed for $resolvedBaseSha" }
    [System.IO.Compression.ZipFile]::ExtractToDirectory($baseZip, $baseSrcDir)
    Remove-Item -Path $baseZip -Force

    $baselineBuildShims = Strip-DanglingVendoredExamples -RepoRoot $baseSrcDir
    if ($baselineBuildShims.Count -gt 0) {
        Write-Output "      Applied manifest-only build shim to temp base archive (zero .rs changes): $($baselineBuildShims -join '; ')"
    }

    # 2. Build baseline release binary in isolated target dir.
    Write-Output "[2/5] Building baseline kdft.exe (--release) in $baseTargetDir..."
    $prevTarget = $env:CARGO_TARGET_DIR
    try {
        $env:CARGO_TARGET_DIR = $baseTargetDir
        Push-Location $baseSrcDir
        cargo build --release -p kdft-cli
        if ($LASTEXITCODE -ne 0) { throw "baseline cargo build failed" }
        Pop-Location

        # 3. Build candidate release binary in separate isolated target dir + export deterministic fixtures.
        Write-Output "[3/5] Building candidate kdft.exe (--release) in $candTargetDir..."
        $env:CARGO_TARGET_DIR = $candTargetDir
        Push-Location $WorktreePath
        cargo build --release -p kdft-cli
        if ($LASTEXITCODE -ne 0) { throw "candidate cargo build failed" }

        Write-Output "[4/5] Generating shared deterministic synthetic fixtures in $fixturesDir..."
        $env:KDFT_FIXTURE_OUT_DIR = $fixturesDir
        cargo test -p kdft-cli --release --test perf_benchmark export_benchmark_fixtures -- --ignored --nocapture
        if ($LASTEXITCODE -ne 0) { throw "fixture export failed" }
        Pop-Location
    } finally {
        $env:CARGO_TARGET_DIR = $prevTarget
        Remove-Item Env:\KDFT_FIXTURE_OUT_DIR -ErrorAction SilentlyContinue
    }

    $baselineExe = Join-Path $baseTargetDir 'release\kdft.exe'
    $candidateExe = Join-Path $candTargetDir 'release\kdft.exe'
    if (-not (Test-Path $baselineExe)) { throw "missing baseline binary: $baselineExe" }
    if (-not (Test-Path $candidateExe)) { throw "missing candidate binary: $candidateExe" }

    $manifest = Get-Content (Join-Path $fixturesDir 'fixtures_manifest.json') -Raw | ConvertFrom-Json

    $scenarios = @(
        [PSCustomObject]@{ name = 'linux_triage_folder';      path = [string]$manifest.linux_triage_folder;      kind = 'folder';           preset = 'filesystem-metadata-only' },
        [PSCustomObject]@{ name = 'linux_triage_folder';      path = [string]$manifest.linux_triage_folder;      kind = 'folder';           preset = 'ir-triage' },
        [PSCustomObject]@{ name = 'linux_triage_folder';      path = [string]$manifest.linux_triage_folder;      kind = 'folder';           preset = 'full-forensic' },
        [PSCustomObject]@{ name = 'collected_windows_triage'; path = [string]$manifest.collected_windows_triage; kind = 'collected_triage'; preset = 'collected-triage' },
        [PSCustomObject]@{ name = 'mixed_windows_corpus';     path = [string]$manifest.mixed_windows_corpus;     kind = 'folder';           preset = 'filesystem-metadata-only' },
        [PSCustomObject]@{ name = 'mixed_windows_corpus';     path = [string]$manifest.mixed_windows_corpus;     kind = 'folder';           preset = 'ir-triage' },
        [PSCustomObject]@{ name = 'linux_lvm_ext_vmdk';       path = [string]$manifest.linux_lvm_ext_vmdk;       kind = 'image';            preset = 'ir-triage' }
    )

    # Snapshot SHA-256 of every synthetic fixture BEFORE benchmarking.
    $beforeFixtureHashes = Get-TreeSha256Map $fixturesDir

    Write-Output "[5/5] Running comparative benchmark ($($scenarios.Count) scenarios; $runPolicy)..."
    $comparisons = @()
    $allEquivalencePassed = $true

    foreach ($sc in $scenarios) {
        Write-Output ("  -> {0} | {1}" -f $sc.name, $sc.preset)
        # Warm-up runs (discarded from steady-state stats)
        for ($w = 1; $w -le $WarmupRuns; $w++) {
            $null = Invoke-CliBenchmarkRun -BinaryPath $baselineExe -BuildLabel 'baseline' -CaseDir $casesDir `
                -ScenarioName $sc.name -EvidencePath $sc.path -EvidenceKind $sc.kind -Preset $sc.preset -RunTag "warmup$w"
            $null = Invoke-CliBenchmarkRun -BinaryPath $candidateExe -BuildLabel 'candidate' -CaseDir $casesDir `
                -ScenarioName $sc.name -EvidencePath $sc.path -EvidenceKind $sc.kind -Preset $sc.preset -RunTag "warmup$w"
        }

        $baseRuns = @()
        $candRuns = @()
        # Interleaved measured runs (alternating order per repetition reduces thermal/OS bias)
        for ($r = 1; $r -le $MeasuredRuns; $r++) {
            if (($r % 2) -eq 1) {
                $baseRuns += Invoke-CliBenchmarkRun -BinaryPath $baselineExe -BuildLabel 'baseline' -CaseDir $casesDir `
                    -ScenarioName $sc.name -EvidencePath $sc.path -EvidenceKind $sc.kind -Preset $sc.preset -RunTag "run$r"
                $candRuns += Invoke-CliBenchmarkRun -BinaryPath $candidateExe -BuildLabel 'candidate' -CaseDir $casesDir `
                    -ScenarioName $sc.name -EvidencePath $sc.path -EvidenceKind $sc.kind -Preset $sc.preset -RunTag "run$r"
            } else {
                $candRuns += Invoke-CliBenchmarkRun -BinaryPath $candidateExe -BuildLabel 'candidate' -CaseDir $casesDir `
                    -ScenarioName $sc.name -EvidencePath $sc.path -EvidenceKind $sc.kind -Preset $sc.preset -RunTag "run$r"
                $baseRuns += Invoke-CliBenchmarkRun -BinaryPath $baselineExe -BuildLabel 'baseline' -CaseDir $casesDir `
                    -ScenarioName $sc.name -EvidencePath $sc.path -EvidenceKind $sc.kind -Preset $sc.preset -RunTag "run$r"
            }
        }

        $comp = Build-ScenarioComparison `
            -Scenario $sc `
            -ResolvedBaseSha $resolvedBaseSha `
            -CandidateIdentity $candIdent `
            -BaseRuns $baseRuns `
            -CandRuns $candRuns
        if (-not $comp.equivalence_passed) { $allEquivalencePassed = $false }

        $baseListStr = (@($comp.baseline_runs_ms | ForEach-Object { [int64]$_ })) -join ','
        $candListStr = (@($comp.candidate_runs_ms | ForEach-Object { [int64]$_ })) -join ','
        Write-Output ("     baseline={0,6}ms [{1}] | candidate={2,6}ms [{3}] | diff={4,6}ms ({5,6}%) | peakMiB={6}->{7} | rows={8} | eq={9}" -f `
            $comp.baseline_median_ms, $baseListStr, `
            $comp.candidate_median_ms, $candListStr, `
            $comp.diff_ms, $comp.diff_pct, $comp.baseline_peak_memory_mib, $comp.candidate_peak_memory_mib, $comp.total_rows_produced, $comp.equivalence_passed)

        $comparisons += $comp
    }

    # Verify synthetic evidence SHA-256 is byte-for-byte unchanged after ALL runs.
    $afterFixtureHashes = Get-TreeSha256Map $fixturesDir
    $evidenceUnchanged = (($beforeFixtureHashes | ConvertTo-Json -Compress) -eq ($afterFixtureHashes | ConvertTo-Json -Compress))

    $report = [PSCustomObject]@{
        schema                              = 'kdft.cli.comparative-benchmark.v2'
        recorded_at_utc                     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        baseline_label                      = 'baseline'
        baseline_commit_sha                 = $resolvedBaseSha
        baseline_build_shims                = @($baselineBuildShims)
        candidate_label                     = 'candidate'
        candidate_head_sha                  = $candIdent.candidate_head_sha
        candidate_branch                    = $candIdent.candidate_branch
        candidate_dirty                     = $candIdent.candidate_dirty
        candidate_identity                  = $candIdent.candidate_identity
        candidate_tracked_changed_count     = $candIdent.candidate_tracked_changed_count
        candidate_tracked_diff_sha256       = $candIdent.candidate_tracked_diff_sha256
        candidate_untracked_source_count    = $candIdent.candidate_untracked_source_count
        candidate_untracked_manifest_sha256 = $candIdent.candidate_untracked_manifest_sha256
        candidate_source_digest             = $candIdent.candidate_source_digest
        candidate_digest_excluded_patterns  = @($candIdent.excluded_patterns)
        run_policy                          = $runPolicy
        warmup_runs                         = $WarmupRuns
        measured_runs                       = $MeasuredRuns
        environment                         = [PSCustomObject]@{
            os            = $osCaption
            cpu           = $cpuName
            rustc_version = $rustcVersion
            profile       = 'release'
        }
        all_equivalence_passed              = $allEquivalencePassed
        evidence_unchanged                  = $evidenceUnchanged
        comparisons                         = @($comparisons)
    }

    $jsonPath = Join-Path $OutputDir 'cli_perf_comparison.json'
    $csvPath = Join-Path $OutputDir 'cli_perf_comparison.csv'
    $report | ConvertTo-Json -Depth 8 | Set-Content -Path $jsonPath -Encoding UTF8

    $csvRows = @(foreach ($c in @($comparisons)) {
        $stageEntries = @(@($c.stages) | Where-Object { $_.baseline_median_ms -ge 20 -or $_.candidate_median_ms -ge 20 -or $_.rows_produced -gt 0 } | ForEach-Object {
            "{0}:{1}->{2}ms({3}%)" -f $_.processor_name, $_.baseline_median_ms, $_.candidate_median_ms, $_.diff_pct
        })
        $stageSummary = $stageEntries -join '; '
        [PSCustomObject]@{
            baseline_commit_sha                 = $c.baseline_commit_sha
            candidate_head_sha                  = $c.candidate_head_sha
            candidate_dirty                     = $c.candidate_dirty
            candidate_identity                  = $c.candidate_identity
            candidate_tracked_diff_sha256       = $c.candidate_tracked_diff_sha256
            candidate_untracked_manifest_sha256 = $c.candidate_untracked_manifest_sha256
            candidate_source_digest             = $c.candidate_source_digest
            warmup_runs                         = $WarmupRuns
            measured_runs                       = $MeasuredRuns
            scenario                            = $c.scenario
            preset                              = $c.preset
            baseline_median_ms                  = $c.baseline_median_ms
            baseline_runs_ms                    = (@($c.baseline_runs_ms) -join ';')
            candidate_median_ms                 = $c.candidate_median_ms
            candidate_runs_ms                   = (@($c.candidate_runs_ms) -join ';')
            diff_ms                             = $c.diff_ms
            diff_pct                            = $c.diff_pct
            speedup_factor                      = $c.speedup_factor
            baseline_rows_per_sec               = $c.baseline_rows_per_sec
            candidate_rows_per_sec              = $c.candidate_rows_per_sec
            baseline_peak_memory_mib            = $c.baseline_peak_memory_mib
            candidate_peak_memory_mib           = $c.candidate_peak_memory_mib
            terminal_status                     = $c.terminal_status
            entries_indexed                     = $c.entries_indexed
            candidates_discovered               = $c.total_candidates_discovered
            candidates_completed                = $c.total_candidates_completed
            candidates_failed                   = $c.total_candidates_failed
            candidates_skipped                  = $c.total_candidates_skipped
            rows_produced                       = $c.total_rows_produced
            equivalence_passed                  = $c.equivalence_passed
            evidence_unchanged                  = $evidenceUnchanged
            stage_summary                       = $stageSummary
        }
    })
    $csvRows | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

    Write-Output ""
    Write-Output "=== SUMMARY ==="
    Write-Output "Baseline commit               : $resolvedBaseSha"
    Write-Output "Candidate identity            : $($candIdent.candidate_identity)"
    Write-Output "Candidate source digest       : $($candIdent.candidate_source_digest)"
    Write-Output "All equivalence checks passed : $allEquivalencePassed"
    Write-Output "All fixtures SHA-256 unchanged: $evidenceUnchanged"
    Write-Output "JSON report: $jsonPath"
    Write-Output "CSV report : $csvPath"

    if (-not $allEquivalencePassed) {
        Write-Error "Equivalence mismatch detected between baseline and candidate."
        exit 1
    }
    if (-not $evidenceUnchanged) {
        Write-Error "Synthetic evidence hashes changed during benchmark!"
        exit 1
    }
} finally {
    if (-not $KeepScratch) {
        Remove-Item -Path $scratchRoot -Recurse -Force -ErrorAction SilentlyContinue
    } else {
        Write-Output "Retained scratch directory: $scratchRoot"
    }
}
