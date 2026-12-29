# Optical media and automatic startup

Open **Virtual machines → select the VM → Storage → Optical drives & startup**.
The panel reads the persistent libvirt definition. Choose **Refresh** after
changing a guest from another session.

## Mount an installer or VirtIO driver disc

1. Obtain a trusted installer or driver ISO from the publisher and compare its
   SHA-256 with the publisher's digest. Add the file to the image library as a
   manual installer and verify it. Unattended Windows installer ISOs already
   registered in the library can also be mounted.
2. Shut down the VM and wait for its pending jobs to finish. Choose an available
   optical drive and the verified image. Review the drive and filename, then
   confirm. Vexa rechecks the file size and SHA-256 before mounting.
3. Start the VM. Use the firmware boot menu if you need to boot from the ISO.
   Mounting a disc leaves the existing boot order intact.
4. After installation, shut down, select **Empty** for that drive and choose
   **Eject**. Ejecting leaves the drive available and does not remove the ISO.

New drives use read-only SATA CD-ROM devices at free targets `sde` or `sdf`.
A guest needs an available SATA port. Existing supported optical targets
`sdb` through `sdf` can be reused. Data disks, host block devices, provisioning
seeds and unrecognized sources cannot be replaced. The VM must have a matching
persistent domain UUID. Live media swaps are unavailable. The operation edits
one device in the persistent definition and checks it again before reporting
success. After an error, refresh the drive list before retrying.

If a library entry was deleted or disabled while its ISO was mounted, restore
and verify the original catalog file before ejecting it. Keep the ISO directory
separate from guest seed storage. Never put private keys, guest seeds or VM disks
in the ISO library.

## Startup policy

**Start this VM when libvirt starts** sets the libvirt autostart flag and saves
the same policy to the panel. Changing the flag leaves the current power state
alone. For a VM imported from an older release, check the displayed hypervisor
state first. There is no automatic change to existing startup policies during
upgrade.

## API

- `GET /api/v1/vms/{id}/media` requires `vms:read`. Catalog choices and
  mounted image IDs require `isos:read`. The response includes `drives`,
  `images`, `stopped`, `busy`, `can_change`, `can_autostart` and `autostart`.
- `PUT /api/v1/vms/{id}/media` requires `vms:read`, `vms:reinstall` and
  `isos:read`. Supply the exact VM name and the previously observed image ID.
  Always include both image fields. Use JSON null for an empty tray. A stale
  source, a running domain or pending job causes a conflict.
- `PATCH /api/v1/vms/{id}` with `{"autostart":true}` or `{"autostart":false}`
  requires `vms:edit` and `vms:power` to change the policy in libvirt. With
  `vms:edit` alone, an unchanged flag is ignored for older clients that send
  the whole form. Guests with private adapters must use ordered startup.

A mount request for an empty drive looks like this.

```json
{
  "target": "sde",
  "image_id": "replace-with-library-id",
  "expected_image_id": null,
  "confirmation": "example-vm"
}
```

Use a scoped bearer key or an authenticated session with its CSRF token.
Mutations are audited. The API never accepts a host filesystem path as media.
