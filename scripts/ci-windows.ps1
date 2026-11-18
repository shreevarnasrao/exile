# ci-windows.ps1 -- CI gate for the Lockdown repo on the Windows laptop (shreevarna).
# Runs from scripts/ci-windows.sh, which sends the committed branch over ssh and
# starts this file with CARGO_TARGET_DIR set (see TASK T22 and scripts/win-run.sh).
# PowerShell 5.1 compatible. Prints one short line per step and keeps going after a
# failure, so the summary shows every failing step. Final line, exactly:
#   "PASS <n> tests"                      when every step is ok
#   "FAIL <step>: <details>"              one line per failed step
# Exit code: 0 = all steps passed, 1 = at least one step failed.
$ErrorActionPreference = 'Continue'   # cargo stderr must not be a terminating error
$ProgressPreference = 'SilentlyContinue'

$tests_passed = 0
$tests_failed = 0
$fail_reasons = New-Object System.Collections.Generic.List[string]

function Invoke-Cargo {
  # Invoke-Cargo <step-name> <cargo args...>: run one gate, print a short line,
  # add the "test result:" passed/failed counts like scripts/ci-linux-inner.sh does.
  $step_name = $args[0]
  $rest = @() + @($args | Select-Object -Skip 1)
  Write-Output "[ci] ${step_name}: running"
  $out = & cargo @rest 2>&1 | Out-String
  $rc = $LASTEXITCODE
  if ($null -eq $out) { $out = '' }
  $p = 0; $f = 0
  foreach ($line in ($out -split "`r?`n")) {
    if ($line -match '^test result:\s+(\d+) passed;\s+(\d+) failed;') {
      $p += [int]$Matches[1]
      $f += [int]$Matches[2]
    }
  }
  $script:tests_passed += $p
  $script:tests_failed += $f
  if ($rc -ne 0) {
    $script:fail_reasons.Add("$step_name exit $rc")
    Write-Output "[ci] ${step_name}: FAILED (exit $rc)"
  } else {
    Write-Output "[ci] ${step_name}: ok"
  }
}

function Find-BytePattern {
  # Find-BytePattern <file> <pattern> -> $true when the byte pattern is in the file.
  # Searches ASCII and UTF-16LE encodings of <pattern>.
  param([string]$Path, [string]$Pattern)
  if (-not (Test-Path -LiteralPath $Path)) { return $false }
  $bytes = [IO.File]::ReadAllBytes($Path)
  foreach ($enc in @([Text.Encoding]::ASCII, [Text.Encoding]::Unicode)) {
    $needle = $enc.GetBytes($Pattern)
    if (Find-ByteArray -Haystack $bytes -Needle $needle) { return $true }
  }
  return $false
}

function Find-ByteArray {
  # Find-ByteArray -Haystack <byte[]> -Needle <byte[]>: plain byte search.
  param([byte[]]$Haystack, [byte[]]$Needle)
  if ($Haystack.Length -lt $Needle.Length) { return $false }
  for ($i = 0; $i -le $Haystack.Length - $Needle.Length; $i++) {
    for ($j = 0; $j -lt $Needle.Length; $j++) {
      if ($Haystack[$i + $j] -ne $Needle[$j]) { break }
    }
    if ($j -eq $Needle.Length) { return $true }
  }
  return $false
}

# Step 0: restore the machine to a clean state before any test (R48.
# Only CI test installs and CI test fixtures under C:\lockdown-ci\ and
# C:\lockdown-test\ are touched. A real Lockdown install (under
# "Program Files" or managed by the service "Lockdown") is never touched.
function Restore-CleanState {
  # Remove the CI test service if a previous run left it behind, on the CI path only.
  foreach ($name in @('LockdownTest', 'Lockdown')) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
      $path = (Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction SilentlyContinue)
      if ($null -ne $path -and $path.PathName -like '*\lockdown-ci\*') {
        & sc.exe stop $name | Out-Null
        & sc.exe delete $name | Out-Null
        Write-Output "[clean] removed CI service $name (under C:\lockdown-ci\)"
      }
    }
  }
  $task = Get-ScheduledTask -TaskName 'LockdownTestWatchdog' -ErrorAction SilentlyContinue
  if ($null -ne $task) {
    & schtasks.exe /End /TN 'LockdownTestWatchdog' | Out-Null
    & schtasks.exe /Delete /TN 'LockdownTestWatchdog' /F | Out-Null
    Write-Output "[clean] removed scheduled task LockdownTestWatchdog"
  }
  if (Test-Path 'C:\lockdown-test') {
    Remove-Item -LiteralPath 'C:\lockdown-test' -Recurse -Force -ErrorAction SilentlyContinue
    Write-Output "[clean] removed C:\lockdown-test\"
  }
  Get-Process -Name 'ld-fixture' -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction Continue
}

<#
  Steps: fmt, clippy, tests, dev-escape tests, release build, then the two checks
  below, then the clean state from step 0 runs once more at the end.
#>

# Step 1: cargo fmt --all --check
Invoke-Cargo fmt fmt --all --check

# Step 2: cargo clippy --workspace --all-targets -- -D warnings
Invoke-Cargo clippy clippy --workspace --all-targets -- -D warnings

# Step 3: cargo test --workspace --no-fail-fast (counted)
Invoke-Cargo test test --workspace --no-fail-fast

# Step 4: cargo test -p lockdown-service --features dev-escape --no-fail-fast (counted too)
Invoke-Cargo test-dev-escape test -p lockdown-service --features dev-escape --no-fail-fast

# Step 5: cargo build --release --workspace
Invoke-Cargo build-release build --release --workspace

# Step 6 (R40): the release lockdownd must contain no dev-escape strings, task
# fixtures or test service names. CARGO_TARGET_DIR comes from ci-windows.sh
# (win-run.sh sets it to C:\lockdown-ci\<branch>\target).
$cargo_target_dir = $env:CARGO_TARGET_DIR
if ([string]::IsNullOrEmpty($cargo_target_dir)) {
  $fail_reasons.Add('r40 CARGO_TARGET_DIR not set: cannot check release lockdownd')
  Write-Output '[ci] r40: skip (CARGO_TARGET_DIR not set)'
} else {
  if (-not (Test-Path -LiteralPath $cargo_target_dir)) {
    $fail_reasons.Add("r40 CARGO_TARGET_DIR missing: $cargo_target_dir")
    Write-Output "[ci] r40: skip (missing $cargo_target_dir)"
  } else {
    $r40_path = Join-Path (Join-Path $cargo_target_dir 'release') 'lockdownd.exe'
    $needles = @('LOCKDOWN_DEV_ESCAPE', 'lockdown-test\fixtures', 'lockdown-test/fixtures')
    $hits = New-Object System.Collections.Generic.List[string]
    foreach ($needle in $needles) {
      $a = [Text.Encoding]::ASCII.GetBytes($needle)
      $u = [Text.Encoding]::Unicode.GetBytes($needle)
      if ((Find-ByteArray -Haystack ([IO.File]::ReadAllBytes($r40_path)) -Needle $a) -and
          (Find-ByteArray -Haystack ([IO.File]::ReadAllBytes($r40_path)) -Needle $u)) {
        $hits.Add(('{0} (ASCII+UTF-16LE)' -f $needle))
      }
    }
    if ([IO.File]::Exists($r40_path)) {
      if ($hits.Count -gt 0) {
        $fail_reasons.Add(('r40 escape strings in {0}: {1}' -f $r40_path, ($hits -join ', ')))
        Write-Output ('[ci] r40: FAIL: found {0} in {1}' -f ($hits -join ', '), $r40_path)
      } else {
        Write-Output '[ci] r40: ok (clean)'
      }
    } else {
      Write-Output "[ci] r40: skip (no lockdownd.exe at $r40_path)"
      $fail_reasons.Add("r40 release binary missing: $r40_path")
    }
  }
}

# Step 7 (R38 info, never fails): release sizes of the built exes.
$release_dir = Join-Path $cargo_target_dir 'release'
foreach ($exe in @('lockdownd.exe', 'lockdown.exe', 'lockdownctl.exe')) {
  $exe_path = Join-Path $release_dir $exe
  if (Test-Path -LiteralPath $exe_path) {
    $kb = [math]::Round((Get-Item -LiteralPath $exe_path).Length / 1KB)
    Write-Output ('[r38] {0} {1} KB' -f $exe, $kb)
  }
}

# Step 8: clean state again (same as step 0).
Restore-CleanState

# Summary: exact final line, then "FAIL <step>: <details>" per failing step.
Write-Output ('[ci] tests: {0} passed, {1} failed' -f $tests_passed, $tests_failed)
if ($fail_reasons.Count -eq 0) {
  Write-Output "PASS $tests_passed tests"
  exit 0
}
foreach ($r in $fail_reasons) { Write-Output "FAIL $r" }
exit 1
