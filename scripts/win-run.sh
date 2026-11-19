#!/usr/bin/env bash
# Run a PowerShell command on the Windows test laptop against a committed branch.
#   scripts/win-run.sh <branch> '<powershell command>'
#   example: scripts/win-run.sh t13-win-procs 'cargo test -p lockdown-service'
# The laptop keeps a checkout and a cargo target dir per branch in C:\lockdown-ci\<branch>.
# Lock tests must use a debug build with the test scope (docs/DECISIONS.md, R41, R47). Never start a
# release block here. Host: LOCKDOWN_WIN (default shree@shreevarna), key ~/.ssh/win_build.
# CPU: every run sits in its own Windows job object with a hard CPU cap. The owner's limit is
# 95% of the laptop in total: each run takes 95% divided by the number of runs alive now
# (C:\lockdown-ci\running\<pid>), and rechecks every 3 s, so runs together stay under 95%.
# LOCKDOWN_WIN_SLOT=<name> gives a run its own checkout and target dir, so two runs of the same
# branch can go at the same time.
# Exit: the command's exit code; 75 when the laptop does not answer; 70 when the copy fails.
set -u
[ $# -eq 2 ] || { echo "usage: win-run.sh <branch> '<powershell command>'" >&2; exit 2; }
branch=$1 cmd=$2
repo=$(git rev-parse --show-toplevel) || exit 2
host=${LOCKDOWN_WIN:-shree@shreevarna}
opts=(-i "$HOME/.ssh/win_build" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30)
timeout 20 ssh "${opts[@]}" "$host" "exit 0" >/dev/null 2>&1 || { echo "the laptop does not answer" >&2; exit 75; }
safe=$(printf '%s' "$branch${LOCKDOWN_WIN_SLOT:+-$LOCKDOWN_WIN_SLOT}" | tr -c 'A-Za-z0-9._-' '_')
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git -C "$repo" bundle create -q "$tmp/b.bundle" "refs/heads/$branch" || { echo "cannot bundle $branch" >&2; exit 70; }
ssh "${opts[@]}" "$host" 'powershell -NoProfile -Command "New-Item -ItemType Directory -Force C:\lockdown-ci\bundles | Out-Null"' >/dev/null &&
  scp -q "${opts[@]}" "$tmp/b.bundle" "$host:C:/lockdown-ci/bundles/$safe.bundle" || { echo "copy to the laptop failed" >&2; exit 70; }
ps="\$ErrorActionPreference='Continue'; \$ProgressPreference='SilentlyContinue'
Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using System.Threading;
public static class LdCpuCap {
  [StructLayout(LayoutKind.Sequential)] struct Rate { public uint Flags; public uint CpuRate; }
  [DllImport(\"kernel32.dll\", SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr a, string n);
  [DllImport(\"kernel32.dll\", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr j, int c, ref Rate i, uint l);
  [DllImport(\"kernel32.dll\", SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr j, IntPtr p);
  [DllImport(\"kernel32.dll\")] static extern IntPtr GetCurrentProcess();
  static IntPtr job; static uint total; static Timer timer; static string dir = @\"C:\\lockdown-ci\\running\";
  static int LiveRuns() {
    int n = 0;
    foreach (string f in Directory.GetFiles(dir)) {
      int pid; bool alive = false;
      if (int.TryParse(Path.GetFileName(f), out pid)) {
        try { alive = !System.Diagnostics.Process.GetProcessById(pid).HasExited; } catch { alive = false; }
      }
      if (alive) { n++; } else { try { File.Delete(f); } catch { } }
    }
    return Math.Max(n, 1);
  }
  static bool SetRate(uint pct) {
    Rate r = new Rate(); r.Flags = 0x1 | 0x4; r.CpuRate = Math.Max(pct * 100, 100);
    return SetInformationJobObject(job, 15, ref r, (uint)Marshal.SizeOf(r));
  }
  public static string Apply(uint pct) {
    total = pct;
    Directory.CreateDirectory(dir);
    File.WriteAllText(Path.Combine(dir, System.Diagnostics.Process.GetCurrentProcess().Id.ToString()), \"\");
    job = CreateJobObject(IntPtr.Zero, null);
    if (!SetRate(total / (uint)LiveRuns())) return \"set failed \" + Marshal.GetLastWin32Error();
    if (!AssignProcessToJobObject(job, GetCurrentProcess())) return \"assign failed \" + Marshal.GetLastWin32Error();
    timer = new Timer(delegate(object o) { try { SetRate(total / (uint)LiveRuns()); } catch { } }, null, 3000, 3000);
    return \"ok\";
  }
}
'@
\$cap = [LdCpuCap]::Apply(95); if (\$cap -ne 'ok') { Write-Output \"[win-run] cpu cap: \$cap\" }
\$d='C:\\lockdown-ci\\$safe'
New-Item -ItemType Directory -Force \$d | Out-Null; (Get-Item \$d).LastWriteTime = Get-Date
# Keep the laptop clean by itself: drop branch checkouts unused for 2 days.
Get-ChildItem C:\\lockdown-ci -Directory | Where-Object { \$_.Name -ne 'bundles' -and \$_.Name -ne '$safe' -and \$_.LastWriteTime -lt (Get-Date).AddDays(-2) } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Set-Location \$d
if (-not (Test-Path .git)) { git init -q . }
git fetch -q -f 'C:\\lockdown-ci\\bundles\\$safe.bundle' '+refs/heads/*:refs/remotes/b/*'; if (\$LASTEXITCODE) { exit 70 }
\$ref = (git for-each-ref --format='%(refname)' refs/remotes/b | Select-Object -First 1)
git checkout -q -f --detach \$ref; git clean -qfdx -e target
\$env:CARGO_TARGET_DIR=\"\$d\\target\"; \$env:CARGO_TERM_COLOR='never'; \$env:CARGO_BUILD_JOBS='12'
& { $cmd }
exit \$LASTEXITCODE"
# The script goes over as a file (UTF-8 with a BOM, so PowerShell 5.1 reads it right): an
# -EncodedCommand of this size passes the 8191-character limit of the Windows command line.
run="run-$safe-$$.ps1"
{ printf '\xef\xbb\xbf'; printf '%s\n' "$ps"; } > "$tmp/$run"
scp -q "${opts[@]}" "$tmp/$run" "$host:C:/lockdown-ci/bundles/$run" || { echo "copy to the laptop failed" >&2; exit 70; }
echo "== win-run on $host: $cmd" >&2
ssh "${opts[@]}" "$host" "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\\lockdown-ci\\bundles\\$run" 2> >(grep -v -e '^#< CLIXML' -e '<Objs Version' >&2)
rc=$?
ssh "${opts[@]}" "$host" "del C:\\lockdown-ci\\bundles\\$run" >/dev/null 2>&1
exit $rc
