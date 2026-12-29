-- Applied inside the version 12 transaction. No existing VM is touched.
CREATE TABLE IF NOT EXISTS vm_annotations (
    vm_id          TEXT PRIMARY KEY REFERENCES vms(id) ON DELETE CASCADE,
    tags_json      TEXT NOT NULL CHECK (json_valid(tags_json) AND json_type(tags_json) = 'array'),
    note_envelope  TEXT NOT NULL,
    revision       INTEGER NOT NULL CHECK (revision > 0),
    updated_at     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS node_maintenance (
    singleton      INTEGER PRIMARY KEY CHECK (singleton = 1),
    enabled        INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    reason         TEXT NOT NULL,
    revision       INTEGER NOT NULL CHECK (revision > 0),
    updated_at     INTEGER NOT NULL
);
