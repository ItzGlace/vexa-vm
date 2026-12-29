-- One worker owns cold disk exports. A schedule never changes VM power state.
CREATE TABLE IF NOT EXISTS vm_backup_schedules (
    vm_id TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    mock INTEGER NOT NULL CHECK(mock IN (0,1)),
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    hour_utc INTEGER NOT NULL CHECK(hour_utc BETWEEN 0 AND 23),
    retain INTEGER NOT NULL CHECK(retain BETWEEN 1 AND 30),
    last_day INTEGER NOT NULL DEFAULT -1,
    PRIMARY KEY(vm_id,mock)
);
CREATE TABLE IF NOT EXISTS vm_backups (
    id TEXT PRIMARY KEY,
    vm_id TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    domain_uuid TEXT NOT NULL,
    mock INTEGER NOT NULL CHECK(mock IN (0,1)),
    created_at INTEGER NOT NULL,
    origin TEXT NOT NULL CHECK(origin IN ('manual','schedule')),
    status TEXT NOT NULL CHECK(status IN ('queued','running','complete','failed','verifying','checking','corrupt','retiring')),
    size_bytes INTEGER,
    sha256 TEXT,
    verified_at INTEGER,
    message TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_vm_backups_busy ON vm_backups(vm_id,mock)
    WHERE status IN ('queued','running','verifying','checking');
CREATE INDEX IF NOT EXISTS idx_vm_backups_recent ON vm_backups(vm_id, created_at DESC);
