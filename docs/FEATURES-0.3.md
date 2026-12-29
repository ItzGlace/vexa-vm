# Vexa VM 0.3.0 feature checklist

This release manages one KVM node. A checked item means the code and controls
are present. See the prerequisites before enabling a feature on real guests.

## Administration

- [x] Light and dark workspaces, responsive navigation, search and keyboard
  shortcuts, sortable inventory, bulk actions, activity history and API reference.
- [x] [VNC](CONSOLE.md) fit and native size, clipboard, phone keyboard,
  touch pan and fullscreen where the browser provides it. One-time access
  and the ten-minute session limit remain in force.
- [x] [Scoped API](API.md), administrator roles, customer links, local SSH key
  generation, [offline recovery](RECOVERY.md), [MCP](MCP.md), screenshots,
  serial access, signed updates and Debian packaging.
- [x] Resource history, [threshold alerts and optional HTTPS notifications](ALERTS.md),
  [maintenance mode, startup order, tags and encrypted notes](OPERATIONS.md).

## VM configuration

- [x] [Topology, CPU models, affinity and pins, shares and caps, NUMA placement,
  hotplug slots, nested virtualization, Hyper-V, ballooning, huge pages,
  disk bus and limits, IOThreads and queue selection](HARDWARE.md).
- [x] BIOS and UEFI, Secure Boot, TPM 2.0, Q35 and i440fx, boot order and menu,
  serial and guest agent channels, crash policy, [offline media and autostart](MEDIA.md).
  Most device choices are made at creation. Existing XML is preserved during upgrade.
- [x] [Primary dual-stack networking and up to three isolated private adapters](INTERFACES.md),
  models, VLAN, MTU, MAC, DNS, directional shaping, per-interface diagnostics,
  [firewall and traffic accounting](NETWORK-SECURITY.md). Secondary private
  networks must exist in libvirt and use static IPv4 configured in the guest.
  Virtual link diagnostics cannot confirm guest application connectivity.
- [x] Snapshots and [cold system-disk exports](BACKUPS.md) with scheduling,
  retention, digest verification and manual recovery. Resource reuse and JSON
  import/export cover sizing profiles. They exclude credentials and disk data.
- [ ] Full-disk cloning, automatic backup restoration and full-node settings
  import are unavailable. Copying a guest requires separate identity, key and
  network preparation. Cold exports exclude TPM state, NVRAM and extra disks.

## Guest automation

- [x] [Linux image presets and Windows media templates](IMAGES.md). Supply
  Windows media, trusted checksums, licenses and signed drivers as applicable.
- [x] [Private cloud-init and Cloudbase-Init plans](PROVISIONING.md), script
  variables, timeouts, redacted progress and confirmed script retry.
  Linux accepts the documented cloud-config subset. Windows PowerShell needs
  a compatible cloud image. Generic installer ISOs cannot consume these plans.
- [x] [Application catalog](CATALOG.md) with 19 preview recipes. Administrator
  approval, a compatible OS and QEMU Guest Agent are required. Verify results in
  a disposable guest before deployment.
- [ ] Nine vendor-guided entries require manual setup. These are 3X-UI,
  cPanel & WHM, CyberPanel, CloudPanel, HestiaCP, DirectAdmin, aaPanel,
  Pterodactyl and Coolify. CGPanel awaits an unambiguous official project URL.

## Site acceptance

Before rollout, verify a representative isolated host with real libvirt,
firmware, storage and network policy. Exercise recovery against copies of test
disks. Test the actual Android and iOS browsers and keyboard layouts used by
operators. Confirm guest agent permissions, alert receivers and backup restore
procedures. The mock backend and Chromium tests cannot verify those environments.
