-- Separate from the serialized lifecycle queue. A slow guest must never block
-- power actions or another VM's provisioning. Only allowlisted options persist.
CREATE TABLE IF NOT EXISTS vm_application_installs (
    id              TEXT PRIMARY KEY,
    vm_id           TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    domain_uuid     TEXT,
    actor_id        TEXT NOT NULL,
    application_id  TEXT NOT NULL,
    options_json    TEXT NOT NULL CHECK (json_valid(options_json)),
    recipe_digest   TEXT NOT NULL,
    timeout_seconds INTEGER NOT NULL CHECK (timeout_seconds BETWEEN 120 AND 3600),
    after_create    INTEGER NOT NULL,
    control_panel   INTEGER NOT NULL,
    retired         INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
    retry_of        TEXT UNIQUE REFERENCES vm_application_installs(id) ON DELETE CASCADE,
    status          TEXT NOT NULL CHECK (status IN ('queued','running','failed','succeeded')),
    progress        INTEGER NOT NULL CHECK (progress BETWEEN 0 AND 100),
    logs_json       TEXT NOT NULL CHECK (json_valid(logs_json)),
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_vm_application_active
    ON vm_application_installs(vm_id) WHERE status IN ('queued','running');
CREATE INDEX IF NOT EXISTS idx_vm_application_history
    ON vm_application_installs(vm_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_vm_application_queue
    ON vm_application_installs(created_at) WHERE status='queued';

CREATE TRIGGER IF NOT EXISTS audit_vm_application_finished
AFTER UPDATE OF status ON vm_application_installs
WHEN NEW.status IN ('succeeded','failed') AND NEW.status <> OLD.status
BEGIN
    INSERT INTO audit_log(occurred_at,actor_type,actor_id,action,resource_type,
                          resource_id,success,details_json)
    VALUES (NEW.updated_at,'admin',NEW.actor_id,'vm.application.' || NEW.status,
            'vm',NEW.vm_id,NEW.status='succeeded',
            json_object('installation_id',NEW.id,'application_id',NEW.application_id));
END;
