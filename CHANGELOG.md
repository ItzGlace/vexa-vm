# Changelog

All notable changes to Vexa-VM are documented here. The project follows Semantic Versioning after
the first stable release.

## 0.3.1 - 2026-12-31

- Replace the pointer with the V and VM console mark across the workspace, sign-in screen, console and app icons.
- Add a [verified iMonitor 2.2.0 preview recipe and CGPanel setup guide](docs/CATALOG-PANELS.md). CGPanel requires an operator to confirm guest networking, SSH and firewall changes.
- Bundle local logos for all 30 catalog entries. Detect [operating system logos](docs/ISO-ICONS.md) in the image library and VM wizard, with a disc icon for unknown media.
- Keep database schema 12. This patch requires no VM or network reconfiguration.

## 0.3.0 - 2026-12-29

### Upgrade and data preservation

- Read the [upgrade checklist](docs/UPGRADE-0.3.md) before the maintenance window.
- Keep existing unlimited, zero and finite allowances and their counters unchanged. Only omitted values on new VM requests inherit the node default. Editing another resource no longer rounds or resends quota bytes.
- A previous release could persist 1 TiB over an unlimited allowance during reconciliation. Review affected records against billing records or a trusted backup before correcting them. Genuine 1 TiB limits remain valid.
- Upgrade SQLite from schema 11 to 12 using one transaction for the new tables. Preserve the master key and take a database backup before upgrading. An older binary requires its matching database.
- Keep existing domain definitions. The new creation profiles do not rewrite existing guest hardware.

### Console and workspace

- Anchor the framebuffer in grid row three. Reapply fit after toolbar, viewport, orientation and fullscreen changes. Test the bundled noVNC client against a local RFB peer in Chrome.
- Introduce the Vexa VM pointer mark, two themes, keyboard search, compact navigation and responsive layouts throughout administration and customer self-service.
- Add sortable inventory, filters, paging, bulk confirmation, clearer charts, activity history and VM tags and encrypted notes. Escape cancels repeated confirmations.

### Guest management

- Add host capability discovery, CPU topology and pinning, hotplug slots, NUMA placement, firmware, TPM, disk and VirtIO queue options. Enforce resource limits on growth.
- Add isolated private adapters, per-interface counters, link inspection, VLAN and MTU validation, directional rates and stale-address checks.
- Add checked image presets, offline ISO changes, persistent autostart and opt-in ordered startup. Schedule, retain and verify cold disk backups.
- Add encrypted guest setup plans, private templates, script status and explicit retries. Offer 19 preview application recipes and nine vendor-guided entries. See [catalog limitations](docs/CATALOG.md).
- Add node maintenance, opt-in alerts and an optional signed HTTPS webhook. Extend the read-only MCP inventory and API reference.

### Release validation

- Run the isolated panel walkthrough and browser suites in Linux CI. Verify Debian payloads and checksums before publication, verify the signed update envelope, and verify signed APT indexes before deployment.
- Refresh locked TLS, JSON and web build dependencies. Require a signed manifest for release publication.

## 0.2.2 - 2026-11-20

### Fixed

- Initialize MCP setup independently of general Settings and the host network-security request.
- Bound setup/settings/authentication reads, show retryable errors, and recheck API-key permissions
  before opening the MCP key form. Permission failures keep key creation disabled.
- Version browser scripts and styles with the running release so upgrades load matching assets.
- Add a retry control and direct API-key link instead of leaving MCP setup at a permanent spinner.

## 0.2.1 - 2026-11-20

### Fixed

- Add the missing Settings → MCP & AI clients setup page and command-palette search entries.
- Provide authenticated bridge/guide downloads, read-only key preparation, and client configuration
  generation with HTTPS validation and explicit write opt-in.
- Add console screenshot, console input, and offline recovery scopes to the API-key creation form.
- Follow Settings hash navigation from search results without leaving a modal open or hiding all tabs.
- Keep the Settings tab bar and setup content within narrow mobile viewports.

## 0.2.0 - 2026-11-20

### Added

- Offline stopped-guest account recovery: Linux libguestfs password setting, explicit direct
  shadow hash fallback, and Windows local SAM password clearing with chntpw. Recovery requires
  a disk backup acknowledgment and typed VM name. It does not require a guest agent, bypass
  disk encryption, or reset domain accounts. Real-disk validation remains an operator prerequisite.
- Separate recovery, console screenshot, and console input API permissions; opt-in customer
  recovery scopes, rate limits, and durable support action auditing.
- Local stdio admin MCP service with scoped bearer authentication, TLS and redirect protections,
  opt-in writes, console screenshots/BIOS keys, and optional pinned-host SSH/serial access.
- Device-local Ed25519 SSH key generation with one-time private-key download and public-key copy.
- VNC clipboard controls, explicit text-to-keystroke fallback, Android/mobile keyboard input,
  touch pan, special keys, and dynamic viewport sizing.
- Operator, recovery, MCP client configuration, and console compatibility documentation.

## 0.1.9 - 2026-09-02

### Fixed

- Create routed persistent TAP devices with Linux `IFF_MULTI_QUEUE` and `vnet_hdr` support so the
  VirtIO multiqueue definition introduced in 0.1.8 can start on every VM size.
- Automatically replace legacy single-queue TAP devices for creating, stopped and failed guests;
  running guests remain online and are migrated safely on their next start.
- Permit configured libvirt image subdirectories in the hardened systemd filesystem policy,
  preventing migrated storage layouts from failing cloud-init seed writes during provisioning.

## 0.1.8 - 2026-09-01

### Added

- Per-administrator least-privilege grants for VM creation, rebuilds, resources, traffic,
  networking, deletion, snapshots and credentials while preserving existing API routes and the
  legacy `vms:write` API-key scope.
- Vhost-backed VirtIO NIC multiqueue for new VMs, plus automatic persistent-definition
  reconciliation for existing guests with up to eight queues.

### Fixed

- Stop dense-node panel starvation caused by treating guest usable memory as a reduced balloon
  target and running fleet-wide `setmem` repairs every 15 seconds.

## 1.7.0 - 2026-08-29

### Security

- Enforce finite traffic allowances in-kernel with a shared nftables byte quota across ingress and
  egress, independently of optional VM firewall and DDoS switches.
- Reassert over-quota link shutdown every five seconds and persist the down state in both live and
  saved libvirt definitions, preventing host restarts or external link changes from reopening access.
- Disable unlimited VM traffic by default. Only a signed-in super administrator can enable it at
  node level; otherwise legacy zero/null allowances receive a positive 1 TiB fallback quota.

### Fixed

- Treat reaching the configured byte limit as exhausted instead of waiting for one additional byte.
- Persist detected TAP names during VM updates and return deterministic libvirt TAP targets during
  first provisioning, preserving fail-closed network policy across stopped-domain creation races.

## 0.1.6 - 2026-08-18

### Fixed

- Reconcile routed public IPv4 `/32` routes immediately when an address is assigned, moved, or
  released, and remove stale per-VM host routes during periodic convergence.
- Safely adopt unambiguous routed topology metadata for legacy libvirt imports so migrated VMs no
  longer fall outside network reconciliation.
- Keep Linux routed guests' public primary address as their outbound source while retaining the
  link-local gateway as an explicit on-link route.
- Allow the hardened Linux Vexa Guest Tools service to open its virtio serial channel.
- Let Guest Tools identify the sole non-loopback NIC when a broken guest has no default route, and
  safely take ownership of cloud-init-generated netplan configuration with rollback on failure.

## 0.1.5 - 2026-08-13

### Added

- Backward-compatible optional `disk_gib` support on administrator reinstall requests. This permits
  a smaller replacement system disk only as part of an explicitly destructive reinstall, while the
  normal VM resize endpoint remains grow-only.
- Host capability flags for safe orchestration of reinstall-time disk replacement and full-memory
  entitlement behavior.

### Fixed

- Memory overcommit now affects admission accounting only: every guest starts with its complete
  configured RAM entitlement instead of a ratio-reduced balloon target.
- Existing running guests whose balloon target was reduced by 0.1.4 are automatically restored to
  their full configured memory, both live and persistently across reboots.
- Removed automatic host-pressure balloon reclamation so a 4 GiB VM remains a 4 GiB VM inside the
  guest while still retaining the VirtIO balloon device for telemetry and explicit repair.

## 0.1.4 - 2026-08-13

### Added

- Configurable CPU and memory overcommit ratios with 4× CPU and 1.5× memory defaults, additive host
  capacity fields, and a Settings panel for live policy changes without altering existing API routes
  or request envelopes.
- Balloon-backed VM admission that preserves each VM's maximum memory entitlement while defining a
  bounded VirtIO balloon floor and retaining host memory headroom.

### Fixed

- Prevented cumulative libvirt interface counters from being charged a second time after a
  temporary zero-counter gap, avoiding false traffic-limit exhaustion and network cutoff after VM
  rebuilds, reboots, or interface sampling gaps.
- Added a regression test covering counter recovery after a zero sample.
- Corrected the remaining legacy repository references in the signed updater manifest and private
  security-report link.

## 0.1.3 - 2026-08-11

### Changed

- Corrected the canonical GitHub repository name from `vaxa-vm` to `vexa-vm` across the signed
  updater, installer, packages, service metadata, documentation, badges, and release links.

## 0.1.2 - 2026-08-11

### Added

- Authoritative live network reconciliation through Vexa Guest Tools for Linux netplan, Windows
  networking, and RouterOS whenever VM addresses are assigned or released.
- Automatic guest address, route, and DNS updates while preserving the same inventory for future
  cloud-init and unattended reinstall provisioning.
- Signed GitHub release delivery configuration for secure one-click updates from the Settings page.

### Changed

- VM address APIs now return the guest-application result and clearly report pending changes when
  an older or disconnected guest agent must be upgraded or reinstalled.

## 0.1.1 - 2026-08-11

### Added

- Default-on managed IP ownership enforcement that binds each VM TAP interface to the public IPv4
  and IPv6 addresses assigned by Vexa-VM, independently from the optional BCP38 policy.
- Shared-bridge and routed per-VM bridge enforcement for inbound and outbound managed-subnet
  traffic, including IPv4 ARP sender-address protection.
- An administrator setting and API field to explicitly disable or re-enable the ownership guard.

### Changed

- IP-pool and address changes now reconcile the ownership rules atomically, with rollback where a
  newly created pool cannot be enforced.
- VM network startup remains fail-closed when required ownership rules cannot be installed.

## 0.1.0 - 2026-08-10

### Added

- Rust/Axum single-node KVM control plane with mock and libvirt hypervisor backends.
- Responsive Tailwind administration panel and versioned REST/OpenAPI interface.
- VM lifecycle, provisioning, snapshots, resize, maintenance, pause/suspend, reinstall and deletion.
- IPv4/IPv6 inventory, routed networking, rate limits, enforced traffic quotas and opt-in firewall,
  DDoS, BCP38, disk-protection and network-protection controls.
- Scoped customer status links and one-time ten-minute same-origin noVNC sessions.
- AES-256-GCM guest secrets, Argon2id accounts, role-based administrators and scoped API keys.
- Linux and Windows Vexa Guest Tools over an authenticated VM-bound virtio-serial channel.
- Host/guest metrics history, durable jobs, activity audit and IP abuse evidence records.
- Verified remote image downloads, signed in-panel update workflow and rollback checks.
- Immutable release archives, one-line installer, Debian packaging and signed APT publication tooling.
