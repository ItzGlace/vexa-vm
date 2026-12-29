//! Render guest files only. QGA selects an existing guest wrapper by UUID.
//! User code, variables and guest stdout/stderr never cross the QGA boundary.
use super::Plan;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};

fn linux_dir(generation: &str) -> String {
    format!("/root/.vexa-{generation}")
}

fn windows_dir(generation: &str) -> String {
    format!(r"C:\Windows\System32\config\systemprofile\Vexa-{generation}")
}

pub(super) fn agent_command(windows: bool, generation: &str, retry: bool) -> Value {
    let mode = if retry { "retry" } else { "probe" };
    let (path, args) = if windows {
        (
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            json!([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "RemoteSigned",
                "-File",
                format!(r"{}\run.ps1", windows_dir(generation)),
                mode
            ]),
        )
    } else {
        (
            "/bin/bash",
            json!([format!("{}/run.sh", linux_dir(generation)), mode]),
        )
    };
    json!({"execute":"guest-exec","arguments":{"path":path,"arg":args,"capture-output":false}})
}

pub(super) fn linux(data: &mut String, plan: &Plan, generation: &str) {
    let dir = linux_dir(generation);
    let mut file = |name: &str, bytes: &[u8]| {
        data.push_str(&format!(
            "  - path: {dir}/{name}\n    owner: root:root\n    permissions: '0600'\n    encoding: b64\n    content: '{}'\n",
            STANDARD.encode(bytes)
        ));
    };
    let mut variables = Vec::new();
    for (key, value) in &plan.variables {
        variables.extend_from_slice(format!("VEXA_{key}={value}\0").as_bytes());
    }
    // A sentinel keeps the file non-empty even with no environment overrides.
    variables.push(0);
    file("variables", &variables);
    file("setup.sh", plan.script.replace("\r\n", "\n").as_bytes());
    file(
        "run.sh",
        LINUX
            .replace("@TIMEOUT@", &plan.timeout_seconds.to_string())
            .as_bytes(),
    );
}

pub(super) fn linux_start(data: &mut String, generation: &str) {
    data.push_str(&format!(
        "  - [/bin/bash, {}/run.sh, start]\n",
        linux_dir(generation)
    ));
}

// The lock covers the state check and the whole run. A probe that obtains it
// after an interrupted boot treats a stale running marker as a failure.
const LINUX: &str = r#"#!/bin/bash
exec </dev/null >/dev/null 2>&1
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd -- "$(dirname -- "$0")"
chmod 700 .
command -v flock >/dev/null
exec 9>>lock
if ! flock -n 9; then
    if [[ $1 == probe ]]; then exit 21; fi
    exit 40
fi
record() { printf '%s\n' "$1" > state.new && mv -f state.new state; }
state=pending
if [[ -f state ]]; then read -r state < state; fi
if [[ $state == running ]]; then state=failed; record failed; fi
case "$1:$state" in
    probe:pending) exit 20 ;;
    probe:succeeded) exit 22 ;;
    probe:failed) exit 23 ;;
    probe:timed_out) exit 24 ;;
    start:pending|retry:failed|retry:timed_out) ;;
    *) exit 40 ;;
esac
record running
while IFS= read -r -d '' item; do
    if [[ -n $item ]]; then export "$item"; fi
done < variables
code=0
timeout --kill-after=10s @TIMEOUT@s /bin/bash ./setup.sh 9>&- || code=$?
case "$code" in
    0) record succeeded; rm -f -- setup.sh variables; exit 0 ;;
    124|137) record timed_out ;;
    *) record failed ;;
esac
exit 1
"#;

pub(super) fn windows(data: &mut String, plan: &Plan, generation: &str) {
    let dir = windows_dir(generation);
    let runner = STANDARD.encode(WINDOWS.replace("@TIMEOUT@", &plan.timeout_seconds.to_string()));
    // Windows PowerShell 5.1 requires a BOM for UTF-8 script files.
    let script = STANDARD.encode(format!("\u{feff}{}", plan.script.trim_start_matches('\u{feff}')));
    let vars = STANDARD.encode(json!(&plan.variables).to_string());
    let launcher = STANDARD.encode(WINDOWS_LAUNCH);
    data.push_str(&format!(
        r#"
$dir = '{dir}'
if (-not (Test-Path -LiteralPath $dir)) {{
  New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
  if (((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {{ throw 'Invalid provisioning directory.' }}
  & "$env:SystemRoot\System32\icacls.exe" $dir '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' | Out-Null
  if ($LASTEXITCODE -ne 0) {{ throw 'Could not secure provisioning directory.' }}
  Write-B64 "$dir\variables.json" '{vars}'
  Write-B64 "$dir\setup.ps1" '{script}'
  Write-B64 "$dir\launch.ps1" '{launcher}'
  Write-B64 "$dir\run.ps1" '{runner}'
  & "$PSHOME\powershell.exe" -NoLogo -NonInteractive -NoProfile -ExecutionPolicy RemoteSigned -File "$dir\run.ps1" start
  if ($LASTEXITCODE -ne 0) {{ throw 'First-boot script failed. Check provisioning status.' }}
}}
"#
    ));
}

const WINDOWS_LAUNCH: &str = r#"$ErrorActionPreference = 'Stop'
$vars = [IO.File]::ReadAllText("$PSScriptRoot\variables.json") | ConvertFrom-Json
foreach ($entry in $vars.PSObject.Properties) {
  [Environment]::SetEnvironmentVariable("VEXA_$($entry.Name)", [string]$entry.Value, 'Process')
}
$global:LASTEXITCODE = 0
& "$PSScriptRoot\setup.ps1"
exit $LASTEXITCODE
"#;

const WINDOWS: &str = r#"param([string]$Mode)
$ErrorActionPreference = 'Stop'
$file = "$PSScriptRoot\state"
function Record([string]$Value) { [IO.File]::WriteAllText($file, $Value) }
try {
  $lock = [IO.File]::Open("$PSScriptRoot\lock", 'OpenOrCreate', 'ReadWrite', 'None')
} catch [IO.IOException] {
  if ($Mode -eq 'probe' -and ($_.Exception.HResult -band 65535) -eq 32) { exit 21 }
  exit 40
}
try {
  $state = 'pending'
  if ([IO.File]::Exists($file)) { $state = [IO.File]::ReadAllText($file) }
  if ($state -eq 'running') { $state = 'failed'; Record 'failed' }
  if ($Mode -eq 'probe') {
    switch ($state) {
      'pending'   { exit 20 }
      'succeeded' { exit 22 }
      'failed'    { exit 23 }
      'timed_out' { exit 24 }
      default     { exit 40 }
    }
  }
  if (!(($Mode -eq 'start' -and $state -eq 'pending') -or
        ($Mode -eq 'retry' -and $state -in 'failed','timed_out'))) { exit 40 }
  Record 'running'
  $p = New-Object System.Diagnostics.Process
  $p.StartInfo.FileName = "$PSHOME\powershell.exe"
  $p.StartInfo.Arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $PSScriptRoot + '\launch.ps1"'
  $p.StartInfo.WorkingDirectory = $PSScriptRoot
  $p.StartInfo.UseShellExecute = $false
  $p.StartInfo.CreateNoWindow = $true
  $p.StartInfo.RedirectStandardOutput = $true
  $p.StartInfo.RedirectStandardError = $true
  if (!$p.Start()) { throw 'Launch failed' }
  $out = $p.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
  $err = $p.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
  if (!$p.WaitForExit(@TIMEOUT@ * 1000)) {
    & "$env:SystemRoot\System32\taskkill.exe" /T /F /PID $p.Id *> $null
    if (!$p.HasExited) { $p.Kill() }
    Record 'timed_out'
    exit 1
  }
  if ($p.ExitCode -ne 0) { Record 'failed'; exit 1 }
  Record 'succeeded'
  Remove-Item -LiteralPath "$PSScriptRoot\setup.ps1", "$PSScriptRoot\variables.json", "$PSScriptRoot\launch.ps1" -Force -ErrorAction SilentlyContinue
  exit 0
} catch {
  Record 'failed'
  exit 1
} finally {
  if ($null -ne $p) { $p.Dispose() }
  $lock.Dispose()
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "90750227-f7f1-4339-9d08-2760a1dccab2";

    #[test]
    fn guest_input_is_never_interpolated_into_commands_or_wrappers() {
        let mut plan: Plan = serde_json::from_value(json!({
            "platform": "linux",
            "script": "echo 'opaque payload'\r\n",
            "variables": {"KEY":"$(ignored)\n'\""},
            "timeout_seconds": 346
        }))
        .unwrap();
        let mut data = String::new();
        linux(&mut data, &plan, ID);
        linux_start(&mut data, ID);
        assert!(data.contains(&STANDARD.encode("echo 'opaque payload'\n")));
        assert!(data.contains(&STANDARD.encode("VEXA_KEY=$(ignored)\n'\"\0\0")));
        assert!(data.contains(&STANDARD.encode(LINUX.replace("@TIMEOUT@", "346"))));
        plan.platform = "windows".into();
        windows(&mut data, &plan, ID);
        assert!(data.contains(&STANDARD.encode(WINDOWS.replace("@TIMEOUT@", "346"))));
        assert!(!data.contains("opaque payload"));
        assert!(!data.contains("$(ignored)"));
    }

    #[test]
    fn qga_uses_only_generation_and_mode_without_output() {
        for windows in [true, false] {
            for retry in [true, false] {
                let command = agent_command(windows, ID, retry);
                assert_eq!(command["execute"], "guest-exec");
                assert_eq!(command["arguments"]["capture-output"], false);
                let args = command["arguments"]["arg"].as_array().unwrap();
                assert_eq!(args.last().unwrap(), if retry { "retry" } else { "probe" });
                assert!(args[args.len() - 2].as_str().unwrap().contains(ID));
                assert!(!command.to_string().contains(['\n', '\r', '\'']));
            }
        }
    }
}
