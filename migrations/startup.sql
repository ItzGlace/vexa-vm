-- Vexa-managed boot order is explicitly enabled per persistent domain.
-- The boot marker prevents a service restart from powering on stopped VMs.
CREATE TABLE IF NOT EXISTS vm_startup (
    vm_id      TEXT PRIMARY KEY REFERENCES vms(id) ON DELETE CASCADE,
    domain_id  TEXT NOT NULL,
    enabled    INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    priority   INTEGER NOT NULL CHECK (priority BETWEEN 1 AND 999),
    delay      INTEGER NOT NULL CHECK (delay BETWEEN 0 AND 600),
    revision   INTEGER NOT NULL CHECK (revision > 0),
    last_boot  TEXT NOT NULL,
    claimed_at INTEGER NOT NULL DEFAULT 0
);
