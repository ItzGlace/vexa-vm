# Cold disk backups

Open a VM and use **Cold backups** next to snapshots. Shut the guest down cleanly and wait
for inventory to show it stopped. Check the retention setting before selecting **Back up now**.
A completed backup is a standalone QCOW2 copy of the current system disk. Use **Verify** to
run a read-only image check and compare the file size and SHA-256 against the original record.

The exporter never stops a guest. It rejects active, paused, managed-save and mismatched
domains and rechecks the VM UUID and power state under the same mutation lock as power
and disk operations. Avoid running separate libvirt or filesystem mutations during a backup.
The lock is shared across domains, so other panel lifecycle actions may wait during conversion.

## Coverage and prerequisites

- Linux, libvirt, qemu-img, local storage and procfs access to the parent service's open file
  descriptors are required for real exports. Mock mode simulates records only in memory
  and creates no disk files. Mock history and schedules are separate from real exports.
- The primary disk must be a clean managed `<name>.qcow2` file under `VEXA_VM_STORAGE`
  with no hard links or symlinks. It may use one direct raw or QCOW2 backing image in
  `VEXA_ISO_STORAGE` with a canonical absolute path and an `.img`, `.raw`, `.qcow` or
  `.qcow2` suffix. Nested chains, external data files and encrypted QCOW2 images are rejected.
- Allow at least the full virtual disk capacity plus 6.25% and 2 GiB of free space. Concurrent
  writers may still exhaust storage. Conversion and hashing each time out at 15 minutes,
  and the integrity check times out at five minutes. A failed export never triggers retention.
- Files are stored at `$VEXA_VM_STORAGE/.vexa-backups/<backup-uuid>.qcow2` in a service-owned
  directory with mode 0700. Completed files have mode 0600. The backup UUID and digest appear
  in the history. Treat each file as sensitive guest data. Arrange encrypted storage and
  separate, tested, access-controlled off-host copies. SHA-256 detects a changed file but
  cannot authenticate a replacement if the database was also compromised.
- Back up the VM definition, extra disks, UEFI variables, TPM state, BitLocker recovery keys
  and panel database separately. These exports exclude RAM and snapshot history. Deleting
  a VM removes its panel records and schedule. Export files remain on disk, so save their
  UUIDs, hashes and VM mapping before deleting a guest.

## Scheduling and retention

Daily scheduling is disabled initially. Choose an hour from 00 through 23 UTC and a retention
count from 1 to 30. The default is seven complete copies. Saving a policy does not delete files.
Each successful export applies the current policy to both manual and scheduled copies of the same
VM and domain UUID, even if the daily schedule is disabled. A policy reduction can remove several
older copies after the next successful export. Archive any copies you must keep elsewhere.

The scheduler queues at most one scheduled attempt per UTC day while the service is available
during the chosen hour. Enabling a policy within that hour may queue an immediate attempt.
There is no catch-up outside that hour. Active guests and guests with another pending task are
skipped and recorded in history. Only one export or verification runs on the node at a time.
Already queued tasks survive service restart and schedule changes. Interrupted operations require
inspection. Check for partial files and compare UUIDs and audit events before manual cleanup.

Corrupt or unverified files do not count towards retention. When a retained file has been
modified, automated deletion stops and the file is flagged for verification. Investigate
unexpected changes before retrying. Avoid using exports as active VM disks or backing images.
Restore to a fresh disk in an isolated environment, validate the recorded digest and image
integrity, and test guest boot and application data before switching workloads. The panel
does not overwrite an existing disk or automatically restore an export.

## Administrative API

These routes require an authenticated Admin or SuperAdmin browser session with both
`vms:read` and `vms:snapshots:write`. Mutations require the session CSRF header and a
JSON `confirmation` field matching the VM name. API keys and customer links cannot use them.
Backup requests, worker results and retention operations are audited.

| Method | Path | Result |
| --- | --- | --- |
| GET | `/api/v1/vms/{id}/backups` | Policy and up to 100 recent records, with active jobs first |
| PUT | `/api/v1/vms/{id}/backups` | Save `enabled`, `hour_utc`, `retain` and `confirmation` |
| POST | `/api/v1/vms/{id}/backups` | Queue a manual export and return HTTP 202 |
| POST | `/api/v1/vms/{id}/backups/{backup}/verify` | Queue an integrity check and return HTTP 202 |

Poll the list endpoint for completion. A 202 response means the worker has yet to report its
result. Verification failures retain the original digest for later comparison.

## Reuse resources for a fresh VM

Select **More → Reuse resources** on the source VM. The wizard checks node capacity and asks
you to confirm a vCPU count, memory size and disk size. Choose a new name, image, network and
credentials, then review the full VM before submitting. This workflow creates a fresh disk.
It leaves the source guest, identity, credentials, quota, IP assignments and disk contents
untouched. Vexa VM does not automatically clone guest disks or rekey a copied operating system.

In **Create virtual machine → Resources**, save reusable resource templates in the current
browser or export them to a JSON file. Importing replaces the local list after confirmation.
Only labels and resource sizes are retained. Treat labels as visible to everyone with access
to that browser profile. Files may contain up to 32 templates and must be no larger than 24 KiB.
