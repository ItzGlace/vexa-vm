//! Durable, explicitly approved application jobs. Neither the recipe nor the
//! output of a guest process is ever passed to a host shell, log or job record.
use std::{collections::BTreeMap, sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use rusqlite::{params, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::{task::JoinSet, time::timeout};
use uuid::Uuid;

use crate::{
    db::Database,
    error::{AppError, AppResult},
    models::{Vm, VmState},
    routes::auth::AuthContext,
    services::catalog::{manifest, recipe, Manifest},
    state::AppState,
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallRequest {
    pub application_id: String,
    #[serde(default)]
    pub options: BTreeMap<String, String>,
    pub confirm: bool,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u32,
    pub retry_of: Option<String>,
}

fn default_timeout() -> u32 {
    900
}

#[derive(Serialize)]
pub struct Installation {
    id: String,
    application_id: String,
    pub status: String,
    progress_percent: u32,
    logs: Vec<String>,
    created_at: i64,
    updated_at: i64,
    retry_safe: bool,
    retired: bool,
    access: Option<&'static str>,
}

fn read_installation(row: &Row<'_>) -> rusqlite::Result<Installation> {
    let application_id: String = row.get("application_id")?;
    let status: String = row.get("status")?;
    let app = manifest(&application_id);
    let retired: bool = row.get("retired")?;
    let retry_safe = !retired
        && status == "failed"
        && app.is_some_and(|a| a.installable && a.retry_safe)
        && !row.get::<_, bool>("retried")?;
    let access = app
        .filter(|_| !retired && status == "succeeded")
        .map(|a| a.access);
    Ok(Installation {
        id: row.get("id")?,
        application_id,
        status,
        progress_percent: row.get("progress")?,
        logs: serde_json::from_str(&row.get::<_, String>("logs_json")?).unwrap_or_default(),
        created_at: row.get("created_at")?,
        updated_at: row.get("updated_at")?,
        retry_safe,
        retired,
        access,
    })
}

pub fn history(db: &Database, vm_id: &str) -> AppResult<Vec<Installation>> {
    db.with_connection(|conn| {
        let mut query = conn.prepare(
            "SELECT i.*, EXISTS(SELECT 1 FROM vm_application_installs r WHERE r.retry_of=i.id) retried
             FROM vm_application_installs i WHERE i.vm_id=?1 ORDER BY i.rowid DESC LIMIT 100",
        )?;
        let rows = query.query_map([vm_id], read_installation)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    })
}

/// Snapshot reverts run inline, outside the jobs table. Hold this VM's
/// channel lock through the revert or through guest detection and enqueue.
/// Once published, the queued/running row prevents a subsequent revert.
pub(crate) async fn admission_guard(
    state: &AppState,
    vm_id: &str,
) -> AppResult<tokio::sync::OwnedMutexGuard<()>> {
    let lock = state
        .guest_tools_locks
        .lock()
        .await
        .entry(vm_id.to_owned())
        .or_default()
        .clone();
    lock.try_lock_owned().map_err(|_| {
        AppError::Conflict("another guest operation is in progress. Refresh the VM and retry".into())
    })
}

pub fn needs_agent(db: &Database, vm_id: &str) -> AppResult<bool> {
    db.with_connection(|conn| {
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM vm_application_installs
             WHERE vm_id=?1 AND after_create=1 AND status='queued')",
            [vm_id],
            |row| row.get(0),
        )?)
    })
}

fn resources(app: &Manifest, vm: &Vm) -> AppResult<()> {
    if vm.vcpus < app.min_vcpus || vm.memory_mib < app.min_memory_mib || vm.disk_gib < app.min_disk_gib {
        return Err(AppError::Validation(format!(
            "{} requires at least {} vCPU, {} MiB RAM and {} GiB disk",
            app.name, app.min_vcpus, app.min_memory_mib, app.min_disk_gib
        )));
    }
    Ok(())
}

pub(crate) fn approved(request: &InstallRequest) -> AppResult<&'static Manifest> {
    if !request.confirm || !(120..=3600).contains(&request.timeout_seconds) {
        return Err(AppError::Validation(
            "confirm installation and choose a 120–3600 second timeout".into(),
        ));
    }
    let app = manifest(&request.application_id)
        .filter(|app| app.installable)
        .ok_or_else(|| AppError::Validation("no verified recipe is available for this application".into()))?;
    if request.retry_of.is_some() && (!app.retry_safe || !request.options.is_empty()) {
        return Err(AppError::Validation(
            "only retry-safe recipes may reuse their original options".into(),
        ));
    }
    Ok(app)
}

fn digest(script: &str) -> String {
    format!("{:x}", Sha256::digest(script.as_bytes()))
}

pub fn enqueue(
    db: &Database,
    auth: &AuthContext,
    vm: &Vm,
    request: &InstallRequest,
    after_create: bool,
    os_id: Option<&str>,
) -> AppResult<Installation> {
    let app = approved(request)?;
    resources(app, vm)?;
    if !after_create && !os_id.is_some_and(|id| app.oses.contains(&id)) {
        return Err(AppError::Validation(
            "the guest OS is not supported by this recipe".into(),
        ));
    }
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().timestamp();
    db.with_transaction(TransactionBehavior::Immediate, |tx| {
        crate::db::require_node_open(tx)?;
        let replacing: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM jobs WHERE vm_id=?1 AND kind IN ('vm.delete','vm.reinstall')
             AND status IN ('queued','running'))",
            [&vm.id],
            |row| row.get(0),
        )?;
        if replacing {
            return Err(AppError::Conflict("guest deletion or reinstall is in progress".into()));
        }
        let conflict: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM vm_application_installs WHERE vm_id=?1 AND retired=0 AND
              (status IN ('queued','running') OR
               (status='succeeded' AND application_id=?2) OR
               (?3 AND control_panel AND application_id<>?2)))",
            params![vm.id, app.id, app.control_panel],
            |row| row.get(0),
        )?;
        if conflict {
            return Err(AppError::Conflict(
                "an installation is active, this application succeeded, or a panel conflicts".into(),
            ));
        }
        let previous: Option<(String, String, String)> = tx
            .query_row(
                "SELECT id, options_json, recipe_digest FROM vm_application_installs
             WHERE vm_id=?1 AND application_id=?2 AND status='failed' AND retired=0 ORDER BY rowid DESC LIMIT 1",
                params![vm.id, app.id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let (options, expected) = match (&request.retry_of, previous) {
            (Some(retry), Some((prior, options, hash))) if retry == &prior => {
                let options = serde_json::from_str(&options)
                    .map_err(|_| AppError::Conflict("invalid prior options".into()))?;
                (options, Some(hash))
            }
            (None, None) => (request.options.clone(), None),
            _ => {
                return Err(AppError::Conflict(
                    "retry the latest failed installation explicitly".into(),
                ))
            }
        };
        // recipe() accepts only static manifest choices. Unknown options and
        // arbitrary text must be rejected before anything is persisted.
        let hash = digest(&recipe(app.id, &options)?);
        if expected.is_some_and(|prior| prior != hash) {
            return Err(AppError::Conflict(
                "the original recipe changed; review the guest before proceeding".into(),
            ));
        }
        let options = json!(options).to_string();
        let first = if after_create {
            "Waiting for VM creation."
        } else {
            "Installation approved."
        };
        tx.execute(
            "INSERT INTO vm_application_installs(id,vm_id,domain_uuid,actor_id,application_id,options_json,
               recipe_digest,timeout_seconds,after_create,control_panel,retry_of,status,progress,logs_json,
               created_at,updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'queued',0,json_array(?12),?13,?13)",
            params![
                id,
                vm.id,
                vm.libvirt_uuid,
                auth.actor_id,
                app.id,
                options,
                hash,
                request.timeout_seconds,
                after_create,
                app.control_panel,
                request.retry_of,
                first,
                now
            ],
        )?;
        tx.execute(
            "INSERT INTO audit_log(occurred_at,actor_type,actor_id,action,resource_type,resource_id,
               request_id,source_ip,user_agent,success,details_json)
             VALUES (?1,'admin',?2,'vm.application.queued','vm',?3,?4,?5,?6,1,?7)",
            params![
                now,
                auth.actor_id,
                vm.id,
                auth.request_id,
                auth.source_ip,
                auth.user_agent,
                json!({"installation_id":id, "application_id":app.id, "retry_of":request.retry_of,
                    "after_create":after_create, "recipe_sha256":hash})
                .to_string()
            ],
        )?;
        Ok(tx.query_row(
            "SELECT *,0 retried FROM vm_application_installs WHERE id=?1",
            [id],
            read_installation,
        )?)
    })
}

struct Task {
    id: String,
    vm_id: String,
    domain_uuid: Option<String>,
    application_id: String,
    after_create: bool,
    options: String,
    digest: String,
    seconds: u32,
    created_at: i64,
}

fn claim(db: &Database) -> AppResult<Option<Task>> {
    db.with_transaction(TransactionBehavior::Immediate, |tx| {
        let now = Utc::now().timestamp();
        // Provisional rows are visible before vm.create is published. The
        // barrier here also prevents accidental dispatch after a failed create.
        tx.execute(
            "UPDATE vm_application_installs AS i SET status='failed',updated_at=?1,
             logs_json=json_insert(logs_json,'$[#]','VM creation failed or the queue expired.')
             WHERE status='queued' AND (created_at<?1-7200 OR (after_create=1 AND EXISTS(
                 SELECT 1 FROM jobs WHERE vm_id=i.vm_id AND kind='vm.create' AND status IN ('cancelled','failed'))))",
            [now],
        )?;
        let next: Option<Task> = tx.query_row(
            "SELECT i.*,COALESCE(i.domain_uuid,
                (SELECT json_extract(j.result_json,'$.vm.uuid') FROM jobs j
                 WHERE j.vm_id=i.vm_id AND j.kind='vm.create' AND j.status='succeeded'
                 ORDER BY j.rowid DESC LIMIT 1)) target_uuid
             FROM vm_application_installs i WHERE status='queued' AND
             (after_create=0 OR EXISTS(SELECT 1 FROM jobs WHERE vm_id=i.vm_id AND kind='vm.create'
                 AND status='succeeded')) ORDER BY i.rowid LIMIT 1",
            [], |row| Ok(Task {
                id: row.get("id")?, vm_id: row.get("vm_id")?, domain_uuid: row.get("target_uuid")?,
                application_id: row.get("application_id")?, after_create: row.get("after_create")?,
                options: row.get("options_json")?, digest: row.get("recipe_digest")?,
                seconds: row.get("timeout_seconds")?, created_at: row.get("created_at")?,
            }),
        ).optional()?;
        if let Some(task) = &next {
            tx.execute(
                "UPDATE vm_application_installs SET status='running',progress=10,updated_at=?1,
                 logs_json=json_insert(logs_json,'$[#]','Checking VM identity and QEMU Guest Agent.')
                 WHERE id=?2", params![now, task.id],
            )?;
        }
        Ok(next)
    })
}

fn progress(db: &Database, id: &str, status: &str, percent: Option<u32>, log: &'static str) -> AppResult<()> {
    db.with_connection(|conn| {
        let count = conn.execute(
            "UPDATE vm_application_installs SET status=?1,progress=COALESCE(?2,progress),
             logs_json=json_insert(logs_json,'$[#]',?3),updated_at=?4 WHERE id=?5 AND status='running'",
            params![status, percent, log, Utc::now().timestamp(), id],
        )?;
        if count != 1 {
            return Err(AppError::NotFound("active installation".into()));
        }
        Ok(())
    })
}

fn recover(db: &Database) -> AppResult<()> {
    // guest-exec can succeed even if the reply is lost. Never replay a
    // dispatched process automatically after a panel interruption.
    db.with_connection(|conn| {
        conn.execute(
            "UPDATE vm_application_installs SET status='failed',updated_at=?1,
             logs_json=json_insert(logs_json,'$[#]','Panel interrupted. Check the guest before retrying.')
             WHERE status='running'",
            [Utc::now().timestamp()],
        )?;
        Ok(())
    })
}

pub async fn worker(state: Arc<AppState>) {
    if recover(&state.db).is_err() {
        tracing::error!("could not recover interrupted application installations");
        return;
    }
    let mut tasks = JoinSet::new();
    loop {
        while tasks.len() < 4 {
            match claim(&state.db) {
                Ok(Some(task)) => {
                    let state = Arc::clone(&state);
                    tasks.spawn(async move {
                        let result = timeout(
                            Duration::from_secs(u64::from(task.seconds) + 390),
                            run(&state.db, state.as_ref(), &task),
                        )
                        .await
                        .unwrap_or(Err("Agent timed out. Check the guest before retrying."));
                        let (status, percent, log) = match result {
                            Ok(()) => ("succeeded", Some(100), "Installer completed successfully."),
                            Err(reason) => ("failed", None, reason),
                        };
                        if progress(&state.db, &task.id, status, percent, log).is_err() {
                            tracing::warn!(installation_id = %task.id, "could not record application result");
                        }
                    });
                }
                Ok(None) => break,
                Err(_) => {
                    tracing::error!("could not claim an application installation");
                    break;
                }
            }
        }
        tokio::select! {
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if result.is_err() {
                    tracing::error!("application task interrupted");
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
    }
}

/// Pass a validated, immutable domain UUID to virsh, never a mutable VM name.
pub fn domain(vm: &Vm) -> Option<String> {
    let uuid = Uuid::parse_str(vm.libvirt_uuid.as_deref()?).ok()?;
    (vm.state == VmState::Running && !uuid.is_nil()).then(|| uuid.to_string())
}

#[async_trait::async_trait]
pub(crate) trait GuestAgent: Sync {
    async fn command(&self, uuid: &str, request: Value) -> Option<Value>;
}

#[async_trait::async_trait]
impl GuestAgent for AppState {
    async fn command(&self, uuid: &str, request: Value) -> Option<Value> {
        // Discard stderr and structured errors from the guest at this boundary.
        self.hypervisor.guest_agent_command(uuid, request).await.ok()
    }
}

pub(crate) async fn guest_os(agent: &dyn GuestAgent, uuid: &str) -> Option<String> {
    let result = timeout(
        Duration::from_secs(5),
        agent.command(uuid, json!({"execute":"guest-get-osinfo"})),
    )
    .await
    .ok()??;
    let id = result.pointer("/return/id")?.as_str()?;
    if id.is_empty() || id.len() > 32 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    Some(id.to_ascii_lowercase())
}

fn guest_command(script: &str, seconds: u32, after_create: bool) -> Value {
    // Keep the base64 recipe on QGA stdin. timeout and flock both execute
    // *inside the guest*. Suppress output even on failure: an installer can
    // print generated credentials or arbitrary terminal control sequences.
    let wait = if after_create {
        "cloud-init status --wait >/dev/null\n"
    } else {
        ""
    };
    let body = format!(
        "set -eu\nexport PATH=/usr/sbin:/usr/bin:/sbin:/bin\numask 077\n{wait}(\n{script}\n) </dev/null\n"
    );
    json!({"execute":"guest-exec","arguments":{
        "path":"/usr/bin/timeout",
        "arg":["--kill-after=10s", format!("{seconds}s"), "/usr/bin/flock", "-n",
               "/run/vexa-application-install.lock", "/bin/sh", "-s"],
        "input-data":STANDARD.encode(body), "capture-output":false
    }})
}

type Outcome<T> = Result<T, &'static str>;

fn exit_status(status: &Value) -> Outcome<bool> {
    match status.pointer("/return/exited").and_then(Value::as_bool) {
        Some(false) => Ok(false),
        Some(true) => match status.pointer("/return/exitcode").and_then(Value::as_i64) {
            Some(0) => Ok(true),
            Some(124 | 137) => Err("Guest execution timeout reached. Check package state before retrying."),
            Some(126 | 127) => Err("A required guest command is unavailable or cannot be executed."),
            _ => Err("Installer failed. Check cloud-init, the guest package log and service journal."),
        },
        None => Err("Invalid agent response. Check the guest before retrying."),
    }
}

async fn run(db: &Database, agent: &dyn GuestAgent, task: &Task) -> Outcome<()> {
    let vm = db
        .get_vm(&task.vm_id)
        .ok()
        .flatten()
        .filter(|vm| vm.id == task.vm_id)
        .ok_or("VM unavailable.")?;
    let uuid = domain(&vm).ok_or("VM must be running with a known domain UUID.")?;
    if task.domain_uuid.as_deref() != Some(&uuid) {
        return Err("VM identity changed.");
    }
    let app = manifest(&task.application_id)
        .filter(|app| app.installable)
        .ok_or("Application is no longer installable.")?;
    resources(app, &vm).map_err(|_| "VM no longer meets resource requirements.")?;
    let options = serde_json::from_str(&task.options).map_err(|_| "Invalid saved options.")?;
    let script = recipe(app.id, &options).map_err(|_| "Recipe no longer accepts these options.")?;
    if script.len() > 512 * 1024 || digest(&script) != task.digest {
        return Err("Approved recipe changed or exceeds the agent limit.");
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let os = loop {
        if let Some(os) = guest_os(agent, &uuid).await {
            break os;
        }
        if !task.after_create || tokio::time::Instant::now() >= deadline {
            return Err(
                "QEMU Guest Agent unavailable. Check the guest channel and qemu-guest-agent service.",
            );
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    };
    if !app.oses.contains(&os.as_str()) {
        return Err("Reported guest OS is unsupported.");
    }
    let eligible = db
        .with_connection(|conn| {
            Ok(conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM vms WHERE id=?1 AND libvirt_uuid=?2 AND state='running')
                 AND NOT EXISTS(SELECT 1 FROM jobs WHERE vm_id=?1
                  AND kind IN ('vm.delete','vm.reinstall')
                  AND (status IN ('queued','running') OR finished_at>=?3))",
                params![task.vm_id, uuid, task.created_at],
                |row| row.get::<_, bool>(0),
            )?)
        })
        .unwrap_or(false);
    if !eligible {
        return Err("VM identity or lifecycle changed. Check the guest before retrying.");
    }
    progress(
        db,
        &task.id,
        "running",
        Some(40),
        "Guest OS and recipe verified. Dispatching installer.",
    )
    .map_err(|_| "Could not persist dispatch.")?;
    let reply = agent
        .command(&uuid, guest_command(&script, task.seconds, task.after_create))
        .await
        .ok_or("Guest command unavailable. Check guest-exec permissions before retrying.")?;
    let pid = reply
        .pointer("/return/pid")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0 && *n <= i32::MAX as u64)
        .ok_or("No valid process ID. Check guest-exec permissions and guest dependencies.")?;
    progress(
        db,
        &task.id,
        "running",
        Some(70),
        "Guest process started. Waiting for its exit status.",
    )
    .map_err(|_| "Could not persist guest status.")?;
    let until = tokio::time::Instant::now() + Duration::from_secs(u64::from(task.seconds) + 30);
    while tokio::time::Instant::now() < until {
        let status = agent
            .command(
                &uuid,
                json!({"execute":"guest-exec-status","arguments":{"pid":pid}}),
            )
            .await
            .ok_or("Agent status unavailable. Inspect the guest before retrying.")?;
        if exit_status(&status)? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
    }
    Err("Guest process status timed out. Inspect the guest before retrying.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{NewJob, NewVm};

    fn request() -> InstallRequest {
        serde_json::from_value(json!({"application_id":"nginx","confirm":true})).unwrap()
    }

    fn fixture() -> (Database, AuthContext, Vm) {
        let db = Database::open_in_memory().unwrap();
        let spec: NewVm = serde_json::from_value(json!({
            "name":"test-apps","hostname":"example.test","os_family":"linux",
            "vcpus":4,"memory_mib":8192,"disk_gib":80,"firmware":"bios",
        }))
        .unwrap();
        let vm = db.create_vm(&spec).unwrap();
        let auth = AuthContext {
            actor_type: "admin",
            actor_id: "example".into(),
            admin: None,
            permissions: vec![],
            session_hash: Some([0; 32]),
            source_ip: None,
            user_agent: None,
            request_id: None,
        };
        (db, auth, vm)
    }

    #[test]
    fn validation_rejects_ambiguous_or_sensitive_inputs() {
        for invalid in [
            json!({"application_id":"nginx","confirm":false}),
            json!({"application_id":"nginx","confirm":true,"timeout_seconds":0}),
            json!({"application_id":"nginx","confirm":true,"timeout_seconds":3601}),
            json!({"application_id":"not-listed","confirm":true}),
        ] {
            assert!(approved(&serde_json::from_value(invalid).unwrap()).is_err());
        }
        assert!(serde_json::from_value::<InstallRequest>(
            json!({"application_id":"nginx","confirm":true,"command":"unsafe"})
        )
        .is_err());
        let (db, auth, mut vm) = fixture();
        let mut req = request();
        req.options.insert("password".into(), "unsafe".into());
        assert!(enqueue(&db, &auth, &vm, &req, false, Some("ubuntu")).is_err());
        assert!(enqueue(&db, &auth, &vm, &request(), false, Some("windows")).is_err());
        vm.memory_mib = 1;
        assert!(enqueue(&db, &auth, &vm, &request(), false, Some("ubuntu")).is_err());
        assert!(history(&db, &vm.id).unwrap().is_empty());
    }

    #[test]
    fn creation_barrier_recovery_and_explicit_retry_are_durable() {
        let (db, auth, vm) = fixture();
        let original = enqueue(&db, &auth, &vm, &request(), true, None).unwrap();
        assert!(needs_agent(&db, &vm.id).unwrap());
        assert!(claim(&db).unwrap().is_none());
        assert!(enqueue(&db, &auth, &vm, &request(), true, None).is_err());
        let create = db
            .enqueue_job(&NewJob {
                kind: "vm.create".into(),
                vm_id: Some(vm.id.clone()),
                actor_type: None,
                actor_id: None,
                payload: json!({}),
                idempotency_key: None,
                max_attempts: 1,
                run_after: None,
            })
            .unwrap();
        let now = Utc::now().timestamp();
        assert!(claim(&db).unwrap().is_none());
        db.claim_next_job("test", now).unwrap().unwrap();
        let uuid = Uuid::new_v4().to_string();
        db.finish_job(&create.id, &json!({"vm":{"uuid":uuid}}), now)
            .unwrap();
        let task = claim(&db).unwrap().unwrap();
        assert_eq!(task.id, original.id);
        assert_eq!(task.domain_uuid, Some(uuid));
        assert!(!needs_agent(&db, &vm.id).unwrap());
        recover(&db).unwrap();
        assert!(claim(&db).unwrap().is_none());
        let first = history(&db, &vm.id).unwrap().remove(0);
        assert_eq!(first.status, "failed");
        assert!(first.retry_safe);
        assert!(enqueue(&db, &auth, &vm, &request(), false, Some("debian")).is_err());
        let retry = InstallRequest {
            retry_of: Some(original.id),
            ..request()
        };
        let second = enqueue(&db, &auth, &vm, &retry, false, Some("debian")).unwrap();
        assert_eq!(claim(&db).unwrap().unwrap().id, second.id);
        progress(&db, &second.id, "succeeded", Some(100), "Completed.").unwrap();
        let items = history(&db, &vm.id).unwrap();
        assert_eq!(items[0].status, "succeeded");
        assert!(items[0].access.is_some());
        assert!(!items[1].retry_safe);
        assert_eq!(
            db.list_audit(None, Some("vm"), Some(&vm.id), 10).unwrap().len(),
            4
        );
        db.delete_vm(&vm.id).unwrap();
        assert!(history(&db, &vm.id).unwrap().is_empty());
    }

    #[test]
    fn disk_replacement_excludes_active_installers_and_retires_only_on_commit() {
        let (db, auth, vm) = fixture();
        let reinstall = NewJob {
            kind: "vm.reinstall".into(),
            vm_id: Some(vm.id.clone()),
            actor_type: None,
            actor_id: None,
            payload: json!({"request": {"image":"test"}}),
            idempotency_key: None,
            max_attempts: 1,
            run_after: None,
        };
        let start = || enqueue(&db, &auth, &vm, &request(), false, Some("debian"));
        let revert_guard =
            || db.with_connection(|conn| crate::db::require_no_active_installation(conn, &vm.id));
        let replace = || db.enqueue_reinstall_job(&reinstall, None, VmState::Running);
        let install = start().unwrap();
        assert!(revert_guard().is_err());
        assert!(replace().is_err());
        assert_eq!(claim(&db).unwrap().unwrap().id, install.id);
        assert!(revert_guard().is_err());
        assert!(replace().is_err());
        progress(&db, &install.id, "succeeded", Some(100), "Completed.").unwrap();
        revert_guard().unwrap();
        assert!(start().is_err());
        let mut php = request();
        php.application_id = "php".into();
        let failed = enqueue(&db, &auth, &vm, &php, false, Some("debian")).unwrap();
        claim(&db).unwrap().unwrap();
        progress(&db, &failed.id, "failed", None, "Failed.").unwrap();
        let job = replace().unwrap();
        let now = Utc::now().timestamp();
        db.claim_next_job("test", now).unwrap().unwrap();
        assert!(history(&db, &vm.id).unwrap().iter().all(|item| !item.retired));
        db.commit_reinstall_password_after_hypervisor(&job.id).unwrap();
        assert!(start().is_err(), "the reinstall is still running");
        db.finish_job(&job.id, &json!({}), now).unwrap();
        let attempts = history(&db, &vm.id).unwrap();
        assert_eq!(attempts.len(), 2);
        assert!(attempts
            .iter()
            .all(|item| item.retired && !item.retry_safe && item.access.is_none()));
        php.retry_of = Some(failed.id);
        assert!(enqueue(&db, &auth, &vm, &php, false, Some("debian")).is_err());
        assert!(!start().unwrap().retired);
    }

    #[test]
    fn qga_uses_a_timed_guest_process_with_private_input_and_no_output() {
        let command = guest_command("echo 'guest only'", 300, true);
        assert_eq!(command["execute"], "guest-exec");
        assert_eq!(command["arguments"]["path"], "/usr/bin/timeout");
        assert_eq!(command["arguments"]["capture-output"], false);
        assert!(!command.to_string().contains("guest only"));
        let body = STANDARD
            .decode(command["arguments"]["input-data"].as_str().unwrap())
            .unwrap();
        let body = String::from_utf8(body).unwrap();
        assert!(body.contains("cloud-init status --wait"));
        assert!(body.contains("echo 'guest only'"));
        assert!(!exit_status(&json!({"return":{"exited":false}})).unwrap());
        assert!(exit_status(&json!({"return":{"exited":true,"exitcode":0}})).unwrap());
        let secret = "hidden sensitive guest text";
        for status in [
            json!({"return":{"exited":true,"exitcode":124,"out-data":secret}}),
            json!({"return":{"exited":true,"exitcode":1,"err-data":secret}}),
            json!({"error":{"desc":secret}}),
        ] {
            assert!(!exit_status(&status).unwrap_err().contains(secret));
        }
    }

    struct MockAgent {
        uuid: String,
        os: &'static str,
        calls: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl GuestAgent for MockAgent {
        async fn command(&self, uuid: &str, request: Value) -> Option<Value> {
            assert_eq!(uuid, self.uuid);
            let command = request["execute"].as_str().unwrap();
            self.calls.lock().unwrap().push(command.to_owned());
            Some(match command {
                "guest-get-osinfo" => json!({"return":{"id":self.os}}),
                "guest-exec" => {
                    assert_eq!(request["arguments"]["capture-output"], false);
                    json!({"return":{"pid":77}})
                }
                "guest-exec-status" => {
                    assert_eq!(request["arguments"]["pid"], 77);
                    json!({"return":{"exited":true,"exitcode":0,"out-data":"private-output"}})
                }
                _ => panic!("unexpected QGA command"),
            })
        }
    }

    #[tokio::test]
    async fn dispatch_revalidates_identity_recipe_and_os_before_guest_execution() {
        let (db, auth, vm) = fixture();
        let mut guest = MockAgent {
            uuid: Uuid::new_v4().to_string(),
            os: "windows",
            calls: Default::default(),
        };
        db.set_vm_state(&vm.id, VmState::Running, None, Some(&guest.uuid), None)
            .unwrap();
        let vm = db.get_vm(&vm.id).unwrap().unwrap();
        enqueue(&db, &auth, &vm, &request(), false, Some("debian")).unwrap();
        let mut task = claim(&db).unwrap().unwrap();
        task.domain_uuid = Some(Uuid::new_v4().to_string());
        assert!(run(&db, &guest, &task).await.is_err());
        task.domain_uuid = Some(guest.uuid.clone());
        let original = std::mem::take(&mut task.digest);
        assert!(run(&db, &guest, &task).await.is_err());
        assert!(guest.calls.lock().unwrap().is_empty());
        task.digest = original;
        assert!(run(&db, &guest, &task).await.is_err());
        assert_eq!(guest.calls.lock().unwrap().as_slice(), ["guest-get-osinfo"]);
        guest.os = "debian";
        run(&db, &guest, &task).await.unwrap();
        assert_eq!(
            guest.calls.lock().unwrap().as_slice(),
            [
                "guest-get-osinfo",
                "guest-get-osinfo",
                "guest-exec",
                "guest-exec-status"
            ]
        );
        let history = history(&db, &vm.id).unwrap();
        assert_eq!(history[0].progress_percent, 70);
        assert!(!json!(history).to_string().contains("private-output"));
    }
}
