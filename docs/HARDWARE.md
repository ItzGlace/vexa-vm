# Hardware and performance

Use `GET /api/v1/hardware/capabilities` with `host:read` or `vms:create` to inspect
the node before creation. The response includes the online host CPU IDs,
NUMA nodes, KVM CPU models and limits, nested feature, available 2 MiB huge
page pool and support flags. The mock backend reports simulated values with
`mock: true`. A libvirt host is probed using Q35 for the preview and checked
again against the selected machine before its disk is created. Device support
also depends on installed firmware, guest drivers and host policy.

For `POST /api/v1/vms`, include the optional `hardware` object alongside
`vcpus`, `firmware` and `machine_type`. Changes from defaults require both
`vms:create` and `vms:resources:write`. This example assumes four allocated
vCPUs and a host reporting the selected features.

```json
{
  "vcpus": 4,
  "hardware": {
    "cpu_model": "host-model",
    "sockets": 1,
    "cores": 2,
    "threads": 2,
    "cpu_percent": 250,
    "cpu_shares": 1024,
    "io_thread": true,
    "disk_queues": 4,
    "disk_iops": 3000,
    "disk_mib_s": 100,
    "boot_menu": true
  }
}
```

## CPU and RAM

- Omit topology entirely or set sockets × cores × threads equal to vCPUs.
  `cpu_model` defaults to `host-passthrough`. Choose `host-model` or a usable
  custom model from `cpu_models` for a different guest CPU.
- `affinity` is an array of online host CPU IDs. `pins` maps each vCPU in order
  to one host CPU in that set. For example, `[0,2,4,6]` binds guest CPU 1 to
  host CPU 2. IDs are zero-based. These settings do not reserve exclusive cores.
- `cpu_shares` is a relative weight from 2 through 262144. Some cgroup
  controllers have narrower ranges. `cpu_percent` caps total domain CPU time
  from 1 through 100 times the number of vCPUs. A value of 250 permits 2.5
  host CPUs over the scheduler period.
- `numa_nodes` strictly binds memory to the listed host nodes. Check available
  memory on those nodes. `hugepages` needs an even memory entitlement and
  enough free preallocated 2 MiB pages. No kernel pools are changed by the panel.
  The `balloon` VirtIO device defaults on.
- `nested` requires host passthrough and an enabled Intel VMX or AMD SVM
  KVM module. It exposes virtualization instructions to the guest. Enable
  only for trusted tenants. `hyperv` enables relaxed timing, virtual APIC
  and spinlock optimizations for Windows.
- For live expansion, omit topology and pins and set `hotplug_max` above the
  initial count, within the reported maximum (up to 512). Slots are not a
  capacity reservation. Use the ordinary resource PATCH to add CPUs within
  the limit. The guest must support CPU hotplug. Shut down for reductions
  and expansion beyond existing slots. A fixed topology, per-CPU pins,
  guest NUMA layout or device queue count above the target blocks resizing.
  Resolve these in a maintenance window before retrying.

## Storage, firmware and devices

- `disk_bus` accepts `virtio` (default), `sata` or `scsi`. Unattended Windows
  supports VirtIO and SATA boot disks. Specify `disk_cache` as `none` (default),
  `directsync`, `writethrough` or `writeback`. Buffered modes use worker threads.
  Review power-loss risk and guest flush behavior before selecting writeback.
- `discard` enables TRIM by default. `ssd` reports nonrotating media on
  SATA or SCSI when libvirt 7.3+ and QEMU support it. `disk_iops` caps total
  operations per second, and `disk_mib_s` caps combined throughput in MiB/s.
  Resizing only grows the virtual device. Extend the partition and filesystem
  in the guest after a verified backup.
- `io_thread` dedicates an I/O thread to a VirtIO disk. With supported
  multiqueue, the automatic disk queue count is the smallest of 8, the vCPU
  count and `max_disk_queues`. A manual `disk_queues` value must be positive
  and within both guest and host limits. NIC queues are configured separately.
- Use Q35 and UEFI with `secure_boot` for signed boot media. Install a compatible
  OVMF package and enrolled keys. `tpm2` requires Q35 and an available CRB
  software TPM. Back up NVRAM, TPM state and recovery keys before servicing
  encrypted guests. A disk snapshot alone may not be sufficient.
- `boot_order` selects `disk`, `cdrom` or `network` first. Keep disk first
  for unattended installation so the guest boots from disk after setup.
  `boot_menu` enables the firmware menu. `serial` and the QEMU `guest_agent`
  channel default on. Installing the agent inside the guest is a separate step.
  `crash_policy` selects `restart`, `destroy` (power off) or `preserve`
  for guest crashes. Use the VM autostart setting for host restart recovery.

These settings are applied to new domains only. Upgrades do not regenerate
existing XML. For non-hotplug changes to an existing hardware layout, plan a
shutdown and full start after editing with the host's libvirt tooling.
A guest reboot alone does not reload an inactive domain definition.
