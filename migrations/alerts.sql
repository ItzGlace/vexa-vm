-- Disabled until an administrator explicitly sets a threshold. The alert
-- history survives VM deletion. VM names are snapshots for the admin UI.
CREATE TABLE IF NOT EXISTS alert_policy (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    revision     INTEGER NOT NULL DEFAULT 0,
    host_cpu     INTEGER CHECK (host_cpu BETWEEN 1 AND 100),
    host_memory  INTEGER CHECK (host_memory BETWEEN 1 AND 100),
    host_storage INTEGER CHECK (host_storage BETWEEN 1 AND 100),
    vm_cpu       INTEGER CHECK (vm_cpu BETWEEN 1 AND 100),
    vm_traffic   INTEGER CHECK (vm_traffic BETWEEN 1 AND 100)
);
INSERT OR IGNORE INTO alert_policy(id) VALUES (1);

CREATE TABLE IF NOT EXISTS threshold_alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    metric      TEXT NOT NULL CHECK (metric IN ('host_cpu','host_memory','host_storage','vm_cpu','vm_traffic')),
    vm_id       TEXT,
    vm_name     TEXT,
    threshold   INTEGER NOT NULL CHECK (threshold BETWEEN 1 AND 100),
    value       REAL NOT NULL,
    sampled_at  INTEGER NOT NULL,
    opened_at   INTEGER NOT NULL,
    closed_at   INTEGER,
    reason      TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_threshold_active
    ON threshold_alerts(metric, COALESCE(vm_id, '')) WHERE closed_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_threshold_closed ON threshold_alerts(closed_at DESC);
