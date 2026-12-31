# Upgrade to Vexa VM 0.3.1

For an existing 0.2.2 or 0.3.0 node, use the same installation method that owns the service.
The bootstrap installer is for fresh hosts. The panel restarts and any open console
session may disconnect. Keep independent node access available.

## Before changing a node

1. Schedule a maintenance window. Pause customer and automation changes, let jobs
   finish, and verify that current guest data is recoverable. Test on an isolated
   copy first. Preserve domain XML, backing images, disks, snapshots, UEFI variables,
   TPM state and any recovery keys separately.
2. Check the database path, free space and current release. The examples use the
   default database and application port. Adapt them to your service configuration.
3. Create a private backup and verify that SQLite reports `ok`. The configuration
   includes the master key. Store the backup encrypted off the node.

```bash
set -eu
db=/var/lib/vexa-vm/vexa.db
sudo test -s "$db"
backup=$(sudo mktemp -d /var/backups/vexa-vm.XXXXXXXX)
sudo sqlite3 -readonly "$db" ".timeout 10000" ".backup '$backup/vexa.db'"
test "$(sudo sqlite3 -readonly "$backup/vexa.db" 'PRAGMA quick_check')" = ok
sudo cp -a /etc/vexa-vm "$backup/config"
readlink -f /opt/vexa-vm/current
printf 'Private backup in %s\n' "$backup"
sudo sqlite3 -readonly "$backup/vexa.db" 'PRAGMA user_version'
```

Never regenerate `VEXA_MASTER_KEY` for an upgrade. The old key is needed to decrypt
guest credentials. Protect the trust store, custom systemd overrides, proxy
configuration and any external secrets as well.

## Choose one upgrade method

### Signed APT installation

Use this path when the Debian package owns the installation and the signed
[repository](DEBIAN-APT.md) is configured. Check the package origin and version.
Abort if APT reports a signature error or proposes unexpected removals.

```bash
dpkg-query -W vexa-vm
sudo apt-get update
apt-cache policy vexa-vm
sudo apt-get install --only-upgrade vexa-vm=0.3.1
```

For a manually installed Debian package without the repository, download and verify
the [matching Debian release](DEBIAN-APT.md#install-a-release-package) and install it
over the existing package. A checksum verifies the downloaded bytes. Prefer signed
APT and a previously verified repository signing key. The Debian package restarts
the panel and keeps the existing environment file. Keep the old package available
for disaster recovery.

### Installer-managed versioned release

Sign in as a super administrator. In **Settings → Updates**, choose **Check signed
release**. Verify the signer against the independently pinned key, check that the
target is 0.3.1, select **Vexa VM**, review the impact, acknowledge maintenance and
choose **Approve selected update**. Confirm the executor reports success.
Do not run `install.sh` again or copy a standalone binary over the service.

If activation is unavailable, review [the trust store and executor](UPDATES.md).
After independently verifying the pinned key and the loopback bind, check readiness.

```bash
sudo systemctl enable --now vexa-update-executor-ready.service
sudo systemctl enable --now vexa-update-dispatch.service vexa-update-dispatch.path
sudo systemctl status vexa-update-executor-ready.service --no-pager
```

## Verify the upgrade

```bash
sudo systemctl is-active vexa-vm
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
sudo sqlite3 -readonly "$db" 'PRAGMA user_version'
sudo sqlite3 -readonly "$db" "ATTACH DATABASE '$backup/vexa.db' AS prior;
  SELECT p.id, p.traffic_limit_bytes, v.traffic_limit_bytes,
         p.traffic_used_bytes, v.traffic_used_bytes
  FROM prior.vms p LEFT JOIN main.vms v ON p.id=v.id
  WHERE v.id IS NULL OR p.traffic_limit_bytes IS NOT v.traffic_limit_bytes
     OR v.traffic_used_bytes < p.traffic_used_bytes;"
```

The schema should report **12**. Investigate any returned rows before resuming
changes. Live usage may increase. Check VM identities, link state, address ownership,
sampled RX/TX, roles, update status and a fresh console link. Confirm the guest
display appears with keyboard tools closed. Refresh cached browser assets and update
the [local MCP bridge](MCP.md) to use the additional inventory tools.

### Historical 1 TiB quotas

An earlier reconciliation path wrote 1,099,511,627,776 bytes to unlimited guests
when new unlimited allocations were disabled. That change was persistent. A current
1 TiB value alone cannot distinguish a genuine contract from an overwritten one.
Use billing records or a snapshot from before that change to review each affected
VM. Never bulk-convert 1 TiB or reset usage to repair an allowance.

Schema 12 preserves null, zero and positive limits. New requests that omit an
allowance use the node default. The unlimited switch controls new assignments.
For a confirmed correction, use **VM → Resources** with the required traffic
permission. A super administrator must permit unlimited assignments before restoring
an unlimited contract. Check the saved allowance and counter after each edit.

### Troubleshooting and rollback

- For readiness failures, inspect `sudo journalctl -u vexa-vm -n 100 --no-pager`
  locally. Check permissions, database location, disk space, missing files and the
  configured master key. Keep sensitive logs private.
- For a blank guest display, check the [console diagnostics](CONSOLE.md).
  For unavailable hardware or private networking, check [host probes](HARDWARE.md)
  and [network prerequisites](INTERFACES.md). Features depend on the actual host.
- Plan rollback before making new changes. The panel helper restores its matching
  application and SQLite snapshot on a failed activation. A later explicit rollback
  requires the recorded receipt and a fresh approval. See [rollback](UPDATES.md#rollback).
- A package upgrade has no equivalent automatic application rollback. Stop writes,
  keep the panel stopped during recovery, preserve the failed state and restore the
  previous package, matching pre-upgrade database and original configuration together.
  Isolate stale WAL and SHM files before restoring. Check service ownership and
  permissions, then verify health. Never point a 0.2.2 binary at schema 12.
  Database rollback loses later changes and usage increments. Reconcile them with
  independent records. The updater does not roll back guest disks.
