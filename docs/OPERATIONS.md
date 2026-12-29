# Operator notes and maintenance

## Organize VMs

In **Virtual machines → VM → Overview**, save comma-separated tags and an operator note. Search for a tag in the inventory. VM read permission grants access to both tags and notes. Customer status links and guest provisioning never receive them. Notes use the existing envelope encryption key with the VM UUID as context. Back up that key with the service configuration and keep credentials out of annotations. Tags are searchable plaintext.

The authenticated API supports these operations.

| Request | Permission | Result |
| --- | --- | --- |
| GET /api/v1/vm-tags | vms:read | Map under `tags` from VM UUIDs to nonempty tag lists |
| GET /api/v1/vms/{id}/annotations | vms:read | VM UUID, tags, notes, revision, last update and edit rights |
| PUT /api/v1/vms/{id}/annotations | vms:read and vms:edit | Replaces both fields and advances the revision |
| GET /api/v1/host/maintenance | host:read or settings:read | Maintenance state, reason, revision, last update and edit rights |
| PUT /api/v1/host/maintenance | settings:read and settings:write | Sets node maintenance and advances the revision |

For either PUT, first GET the resource and send its `revision`. A stale revision returns HTTP 409. Reload, review the previous edits and merge your changes. Session requests require the standard CSRF header. Each successful write records the actor and impact in the same database transaction. Audit records omit the actual tags, note and reason.

An annotations request takes the following form. Use the actual `vm_id` returned by GET, even when requesting a VM by name.

```json
{"vm_id":"d6e9b119-1920-435e-995f-f7c3259189bc","revision":0,"tags":["production","eu-west"],"notes":"Coordinate shutdown with the database team."}
```

Supply at most 16 tags of 1–32 ASCII letters, digits, periods, underscores, hyphens or colons. The server lowercases and deduplicates them. Notes allow 4,096 plain-text characters. Send an empty array and empty string to clear both fields. Permanent VM deletion removes its annotations.

## Pause provisioning during host work

Open **Settings → General → Node maintenance** and enter a single-line reason of up to 240 characters. Operators with node or settings read access can see the reason. Confirm before work begins. An API request looks like this.

```json
{"enabled":true,"reason":"Storage controller servicing","revision":0}
```

The switch persists across restarts. It rejects new creation, reinstall, start, resume, reboot and reset requests, including bulk operations, compatibility routes and customer links. Already accepted jobs continue. Review running jobs and separately shut down guests as needed. Shutdown, forced stop and suspend remain available. This switch does not change libvirt autostart, disconnect guests or prevent actions taken outside the panel. Existing per-VM customer maintenance controls remain independent.

After verifying host readiness, select **End maintenance** or PUT `enabled` false and an empty `reason` with the latest revision. Rejected requests must be submitted again.

## Order guest starts after a host reboot

Under **Virtual machines → VM → Resources → Ordered startup**, enable Vexa startup for a persistent domain whose libvirt autostart is disabled. If you just changed libvirt autostart, choose **Refresh** first. Existing domains keep their settings. This feature is off by default. Enabling or editing a policy never powers on the guest immediately.

Choose an order from 1 to 999. Lower numbers run first, with VM UUID as the tie-breaker. Set a delay of 0 to 600 seconds before each start. For example, a database at order 10 with no delay starts before a web server at order 20 with a 45-second delay. The latter waits 45 seconds after the first power job finishes. This does not test service readiness inside the guest.

The service reads the Linux kernel boot ID and uptime and claims the ordered plan once. It admits scheduled starts during the first two hours after boot. Keep the total startup time within this window. A Vexa service restart will not replay a claimed plan. Following an interrupted plan or a maintenance window, review Activity and start any remaining guests manually. Running domains, stale identities, changed policies, concurrent VM jobs, node or VM maintenance and libvirt autostart prevent a scheduled start. Vexa uses the standard power queue, including network and traffic protections. Independent libvirt autostart remains under libvirt control.

GET /api/v1/vms/{id}/startup requires `vms:read`. It returns the following fields plus `can_edit` and `unavailable` (a reason or null). To save, PUT these fields using the current revision and canonical VM UUID. Writing requires `vms:read`, `vms:edit`, `vms:power` and `settings:write`.

```json
{"vm_id":"d6e9b119-1920-435e-995f-f7c3259189bc","enabled":true,"order":20,"delay_seconds":45,"revision":0}
```
