# First-boot provisioning

Select an automated raw or qcow2 cloud image in **Create VM**. Enter the guest administrator, hostname, SSH public keys, addresses and DNS in their usual fields. Under **First boot**, enable a plan, review the selected settings, and confirm creation. These options apply only to that new VM. Reinstalling a VM retires its previous plan.

## Image requirements

- Linux images need cloud-init with the NoCloud datasource and support for the requested modules. Bash scripts require Bash, GNU coreutils, util-linux flock and a working distribution repository for the QEMU Guest Agent package.
- Windows images need Cloudbase-Init configured for NoCloud and PowerShell user data. The catalog entry must declare cloud-init support and set `metadata.guest_tools_provisioner` to `cloudbase-init-nocloud`. The script requires Windows PowerShell 5.1, a standard `C:\Windows` installation and a policy allowing locally created scripts. Install the signed VirtIO serial driver and QEMU Guest Agent in the image for status checks and retries.
- A script requires the QEMU Guest Agent channel enabled in the hardware settings. Linux automatically adds `qemu-guest-agent` to the package list and requests service startup. A failed package installation or missing channel can leave a guest unable to report status. The separate Vexa Guest Tools channel continues to serve authenticated guest management.
- Manual installers, unattended Windows installer ISOs and preconfigured appliances have their own installation paths. They cannot consume these custom cloud plans. The mock hypervisor reports simulated delivery without executing any guest code.

## Plans and templates

Create a private template from the form, then load it into a new creation request on a compatible image. Templates are scoped to the current administrator and stored under a separate encrypted envelope for each ID. Each administrator can keep 50 uniquely named templates. Names use 1–64 ASCII letters, digits, spaces, periods, hyphens and underscores. Loading a template reveals its contents to the owner. Store no credentials or personal information in template names.

The optional `provisioning` field on `POST /api/v1/vms` takes a plan. The example below uses cloud-init packages, adds a password-locked user without sudo, and writes a deployment label in the guest.

```json
{
  "platform": "linux",
  "locale": "en-GB",
  "timezone": "Europe/London",
  "users": ["observer"],
  "packages": ["curl", "jq"],
  "upgrade": true,
  "user_data": {"resize_rootfs": true},
  "script": "set -eu\nprintf '%s\\n' \"$VEXA_SITE\" > /etc/deployment-site\n",
  "variables": {"SITE": "london"},
  "timeout_seconds": 600
}
```

The Linux plan overrides the default timezone and accepts `en-US`, `en-GB` or `fa-IR`. Use up to 16 additional Linux usernames and 64 distribution package names. Package upgrades run on first boot. Future patch scheduling remains a guest OS policy. Custom user data accepts a JSON object of up to 32 KiB. Supported cloud-config extensions are `apt`, `yum_repos`, `snap`, `ca_certs` and `growpart` objects, a string array for `ssh_import_id`, and a boolean for `resize_rootfs`. Check module availability and specific keys against the image's cloud-init release. Vexa reserves the administrator, SSH settings, guest bootstrap files, command order and network settings.

Windows plans use only the platform, script, variables and timeout.

```json
{
  "platform": "windows",
  "script": "Set-Content -LiteralPath 'C:\\ProgramData\\deployment-site.txt' -Value $env:VEXA_SITE",
  "variables": {"SITE": "london"},
  "timeout_seconds": 300
}
```

Scripts may contain up to 64 KiB of UTF-8 text without NUL. Up to 32 uppercase variable names starting with a letter may contain digits and underscores and be up to 32 characters long. Values are strings of at most 4 KiB each. The guest receives each value as a `VEXA_` environment variable. Vexa never interpolates values into source code. The script timeout defaults to 600 seconds and permits 30–7200 seconds. Package resolution and other cloud-init modules have their own timeouts. Provisioning runs with guest administrator privileges. Review repository sources and script contents before approving creation.

## Status and retries

On **VM details**, **Refresh** reads stored state and **Check guest status** contacts the agent. The log shows up to 50 recorded state transitions. Seed delivery means the ISO was attached. It does not prove that cloud-init applied every directive. For a script, a successful probe confirms the guest wrapper recorded a zero exit code. Check the guest directly for module-specific failures, using `cloud-init status --long` on Linux or the Cloudbase-Init service logs on Windows. A guest administrator can alter the guest's own status records.

After a script fails or times out, review partial changes inside the guest and make sure repeating them is safe. **Retry script** requires confirmation, rechecks the current guest and reruns only its protected first-boot script. Cloud-init account, network and package modules are not replayed. No automatic retry follows an ambiguous transport failure. Probe again once the guest agent is available. If a script fails before the wrapper is created, repair the guest or provision a replacement after preserving any data.

The hypervisor writes the seed ISO and uses QEMU guest operations to check a generation-specific wrapper. Guest scripts never run in a host shell. The wrapper suppresses script output and removes its separate input files on success. Seed media, the guest's cloud-init cache and VM backups can still contain script contents or variables. Use short-lived credentials retrieved inside the guest and protect the seed storage and backups as sensitive data. Do not put private keys or long-lived tokens in user data. The panel stores only the encrypted plan while creation is pending, clears its envelope on completion, and records status changes without storing script output.

## Access and API

Only enabled Admin and SuperAdmin browser sessions with `vms:create` may submit plans or manage private templates. Use a valid CSRF token on all mutations. Status and probes also require `vms:read`. Retrying requires `vms:power` and `vms:password:write`. API keys and customer sessions have no provisioning access.

| Method and route under /api/v1 | Purpose |
| --- | --- |
| GET /provisioning/templates | List the current administrator's template IDs, names and platforms |
| POST /provisioning/templates | Save a JSON object containing `name` and `plan` |
| GET /provisioning/templates/:id | Load a private template using a no-store response |
| DELETE /provisioning/templates/:id | Delete a private template |
| GET /vms/:id/provisioning | Read stage, platform, script availability, retry eligibility and event history |
| POST /vms/:id/provisioning/probe | Send `{}` to refresh guest script status |
| POST /vms/:id/provisioning/retry | Send `{"confirm":true}` to retry a confirmed failure |

Template creation, reads, deletion, provisioning requests, probes and retries leave audit events. Normal jobs and audit details never contain the plan.
