-- These records never change VM settings. Plans belong only to new requests.
CREATE TABLE IF NOT EXISTS provisioning_templates (
    id TEXT PRIMARY KEY,
    admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    name TEXT NOT NULL COLLATE NOCASE,
    platform TEXT NOT NULL CHECK (platform IN ('linux','windows')),
    envelope TEXT NOT NULL,
    UNIQUE (admin_id, name)
);

CREATE TABLE IF NOT EXISTS vm_provisioning (
    vm_id TEXT PRIMARY KEY REFERENCES vms(id) ON DELETE CASCADE,
    generation TEXT NOT NULL UNIQUE,
    platform TEXT NOT NULL CHECK (platform IN ('linux','windows')),
    has_script INTEGER NOT NULL CHECK (has_script IN (0,1)),
    envelope TEXT,
    status TEXT NOT NULL CHECK (status IN
        ('staged','create_failed','simulated','seeded','running','succeeded','failed','timed_out')),
    revision INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS provisioning_events (
    id INTEGER PRIMARY KEY,
    vm_id TEXT NOT NULL REFERENCES vm_provisioning(vm_id) ON DELETE CASCADE,
    at INTEGER NOT NULL,
    status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS provisioning_events_vm ON provisioning_events(vm_id, id);
CREATE TRIGGER IF NOT EXISTS provisioning_staged AFTER INSERT ON vm_provisioning
BEGIN
    INSERT INTO provisioning_events(vm_id, at, status) VALUES (NEW.vm_id, unixepoch(), NEW.status);
END;
CREATE TRIGGER IF NOT EXISTS provisioning_changed AFTER UPDATE OF status ON vm_provisioning
WHEN OLD.status != NEW.status
BEGIN
    INSERT INTO provisioning_events(vm_id, at, status) VALUES (NEW.vm_id, unixepoch(), NEW.status);
END;
