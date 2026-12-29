# Installing applications in a VM

Open **Applications** or the application section of a VM. Select the guest,
review its operating system, available resources, network exposure, license
and configuration, then confirm the installation. For a new VM, select one
application during creation and include it in the final review. Leave the
QEMU agent channel and automatic startup enabled.

Only entries with an installer can be queued. The catalog links to official
documentation and identifies the allowed versions, ports, prerequisites and
license for each entry. Vendor-managed installations still require the
vendor's setup process and any applicable subscription. A catalog listing
does not certify that an installer has passed a live guest test on your host.

## Compatibility

- Use libvirt and a Debian 12/13 or Ubuntu 22.04/24.04 amd64 guest with
  systemd, trusted APT sources, working DNS, correct time and sufficient free
  disk space. The VM resource check uses allocated capacity. A particular
  recipe may require more resources or a narrower OS range.
- Keep the VM running. Existing guests need QEMU Guest Agent running as
  root with the standard channel and the commands `guest-get-osinfo`,
  `guest-exec` and `guest-exec-status` enabled. The separate Vexa Guest Tools
  channel does not grant these operations. Use the guest's package manager
  to install `qemu-guest-agent` and enable its service if necessary.
- New guests need a cloud-init image. Vexa requests QEMU Guest Agent during
  initialization and waits for VM creation, a guest OS probe and cloud-init
  completion before installing the application. The probe has five minutes
  after dispatch. Installer timeouts range from 120 to 3600 seconds and
  default to 900. Allow extra time for large package and container downloads.
- The mock backend can display the catalog. It cannot execute or certify a
  guest installation. Windows, manual installers and appliance images are
  outside this workflow.

## Access and safety

An administrator or super administrator must use a browser session with
`vms:read`, `vms:edit` and `vms:reinstall`. Creating a VM also needs
`vms:create`. All writes require the session CSRF token and explicit
confirmation. API keys can read the catalog and installation history with
`vms:read`. Neither a wildcard key nor a customer link can start an installer.
Node maintenance blocks new installation requests.

The scheduler stores selected manifest choices, the recipe digest and the
requesting administrator. Jobs are bound to the VM record and the libvirt
domain UUID. Only reviewed, compiled recipes are accepted. Vexa supplies
their bytes to QEMU Guest Agent on standard input. The guest runs the
installer with a timeout and a guest-local lock. The panel does not invoke
the recipe in a host shell, accept a URL or shell command from the browser,
or collect guest output. Credentials, private keys and tokens cannot be
supplied through application options.

The installation history includes stage messages, completion status and
access instructions supplied by the manifest after success. Messages omit
raw installer output, which can contain secrets. Read detailed diagnostics
inside the guest. Verify each service, secure its administrator account,
and check firewall exposure before allowing external connections. Installing
an application does not create a Vexa firewall rule.

Only one job can be active per VM. Jobs can run on up to four VMs in parallel.
The scheduler rejects duplicate successful installations and conflicting
control panels. A failed panel installation can leave files and services
behind, so it also prevents another panel installation. Existing guest
software outside Vexa's history can still conflict. Use a clean guest and
take a backup before making changes. Finish any queued or running installer
before reverting a snapshot or reinstalling a VM. After a successful disk
replacement, attempts on the previous system stay in the history with
`retired: true`. They cannot be retried and their access details are hidden.

## API

The authenticated endpoints are `GET /api/v1/applications` and
`GET /api/v1/vms/{id}/applications`. The latter returns up to 100 attempts,
newest first. On an eligible administrator session it probes an idle
guest's OS and reports the detected ID and any blocking reason.

To submit an installation use `POST /api/v1/vms/{id}/applications` with the
following JSON. The same object can be the `application` field of a VM
creation request.

    {
      "application_id": "nginx",
      "options": { "startup": "Enable at boot" },
      "timeout_seconds": 900,
      "confirm": true
    }

HTTP 202 means the request entered the queue. Poll the guest's application
history for `queued`, `running`, `succeeded` or `failed`. Installation
progress represents observed phases. A successful VM creation job alone
does not establish the outcome of its application installation.

## Failure and retry

If the guest agent is unreachable, check the domain channel and
`systemctl status qemu-guest-agent` inside the guest. Inspect
`cloud-init status --long`, `/var/log/apt/term.log` and the relevant
service journal. Exit status 124 or 137 can indicate timeout or termination.
Do not assume a lost status response means the guest process stopped.

A panel restart marks interrupted jobs as failed. It never automatically
replays an installer. Confirm that the previous command stopped and check
the package manager state before choosing **Retry**. Only the latest
failed attempt of a retry-safe recipe is eligible. Send the same POST with
`application_id`, `confirm` set to true and `retry_of` set to the failed
installation ID. Omit `options` to reuse the original choices. The service
rejects a changed recipe digest or incompatible guest and records queue
and completion events in the audit log. A partially installed application
may need manual cleanup or a restored backup.

## Adding a recipe

Use `src/services/catalog.rs` and its module directory. Add a manifest with
official source, version, licensing, resource bounds, supported systems,
ports, access steps, panel conflicts and retry policy. Map each allowed
choice to a reviewed literal action. Reject unknown choices and never
interpolate request text into commands. Prefer signed distribution packages
or pinned vendor artifacts with a verified digest. Include guest-side
preflight checks and a service readiness test. Keep unsupported entries
manual until the installation and failure paths can be verified.
