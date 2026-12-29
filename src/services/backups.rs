//! Admin-only cold disk exports. SQLite owns admission, scheduling and retention.
//! The backend owns disk paths, UUID identity checks and lifecycle serialization.
use crate::{
    db::Database,
    error::{AppError, AppResult},
    hypervisor::{DiskBackup, Hypervisor, HypervisorError},
    models::{AdminRole, NewAuditEvent, Vm, VmState},
    routes::auth::AuthContext,
    state::AppState,
};
use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    confirmation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    enabled: bool,
    hour_utc: u8,
    retain: u8,
    confirmation: String,
}

fn now() -> i64 {
    Utc::now().timestamp()
}

fn authorize(auth: &AuthContext) -> AppResult<()> {
    if auth.session_hash.is_none()
        || !matches!(
            auth.admin.as_ref().map(|a| a.role),
            Some(AdminRole::Admin | AdminRole::SuperAdmin)
        )
    {
        return Err(AppError::Forbidden);
    }
    auth.require("vms:read")?;
    auth.require("vms:snapshots:write")
}

fn target(state: &AppState, auth: &AuthContext, id: &str, confirmation: Option<&str>) -> AppResult<Vm> {
    authorize(auth)?;
    let vm = state
        .db
        .get_vm(id)?
        .ok_or_else(|| AppError::NotFound("VM".into()))?;
    if confirmation.is_some_and(|name| name != vm.name) {
        return Err(AppError::Validation("confirmation must match the VM name".into()));
    }
    Ok(vm)
}

fn audit(
    db: &Database,
    auth: Option<&AuthContext>,
    vm: &str,
    action: &str,
    success: bool,
    details: Value,
) -> AppResult<()> {
    db.append_audit(&NewAuditEvent {
        actor_type: auth.map_or("system", |a| a.actor_type).into(),
        actor_id: auth.map(|a| a.actor_id.clone()),
        action: action.into(),
        resource_type: "vm".into(),
        resource_id: Some(vm.into()),
        request_id: auth.and_then(|a| a.request_id.clone()),
        source_ip: auth.and_then(|a| a.source_ip.clone()),
        user_agent: auth.and_then(|a| a.user_agent.clone()),
        success,
        details,
    })?;
    Ok(())
}

fn response(status: StatusCode, value: Value) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(value)).into_response()
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let vm = target(&state, &auth, &id, None)?;
    let mock = state.hypervisor.simulated_backups();
    let data = state.db.with_connection(|conn| {
        let policy = conn.query_row(
            "SELECT enabled, hour_utc, retain FROM vm_backup_schedules WHERE vm_id=?1 AND mock=?2",
            params![vm.id, mock],
            |r| Ok(json!({"enabled":r.get::<_,bool>(0)?, "hour_utc":r.get::<_,u8>(1)?, "retain":r.get::<_,u8>(2)?})),
        ).optional()?.unwrap_or_else(|| json!({"enabled":false,"hour_utc":2,"retain":7}));
        let mut stmt = conn.prepare(
            "SELECT id,created_at,origin,status,size_bytes,sha256,verified_at,message FROM vm_backups
             WHERE vm_id=?1 AND mock=?2
             ORDER BY status IN ('running','checking','queued','verifying','retiring') DESC, created_at DESC, rowid DESC LIMIT 100"
        )?;
        let rows = stmt.query_map(params![vm.id, mock], |r| {
            let status: String = r.get(3)?;
            let status = match status.as_str() {
                "checking" => "verifying",
                "retiring" => "running",
                other => other,
            };
            Ok(json!({
                "id":r.get::<_,String>(0)?, "created_at":r.get::<_,i64>(1)?,
                "origin":r.get::<_,String>(2)?, "status":status,
                "size_bytes":r.get::<_,Option<i64>>(4)?, "sha256":r.get::<_,Option<String>>(5)?,
                "verified_at":r.get::<_,Option<i64>>(6)?, "message":r.get::<_,Option<String>>(7)?,
            }))
        })?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({"vm_name":vm.name,"mock":mock,"schedule":policy,"backups":rows,
                  "powered_off":vm.state==VmState::Stopped && vm.libvirt_uuid.is_some()}))
    })?;
    Ok(response(StatusCode::OK, data))
}

pub async fn schedule(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(input): Json<Schedule>,
) -> AppResult<Response> {
    let vm = target(&state, &auth, &id, Some(&input.confirmation))?;
    if input.hour_utc > 23 || !(1..=30).contains(&input.retain) {
        return Err(AppError::Validation(
            "choose a UTC hour from 0 to 23 and keep 1 to 30 backups".into(),
        ));
    }
    let mock = state.hypervisor.simulated_backups();
    audit(
        &state.db,
        Some(&auth),
        &vm.id,
        "vm.backup.schedule.request",
        true,
        json!({"enabled":input.enabled,"hour_utc":input.hour_utc,"retain":input.retain,"mock":mock}),
    )?;
    state.db.with_connection(|conn| {
        conn.execute(
            "INSERT INTO vm_backup_schedules(vm_id,mock,enabled,hour_utc,retain) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(vm_id,mock) DO UPDATE SET enabled=excluded.enabled,
               hour_utc=excluded.hour_utc,retain=excluded.retain",
            params![vm.id, mock, input.enabled, input.hour_utc, input.retain],
        )?;
        Ok(())
    })?;
    Ok(response(StatusCode::OK, json!({"saved":true})))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(input): Json<Confirmation>,
) -> AppResult<Response> {
    let vm = target(&state, &auth, &id, Some(&input.confirmation))?;
    if vm.state != VmState::Stopped || vm.libvirt_uuid.is_none() {
        return Err(AppError::Conflict(
            "shut down the VM and wait for inventory to refresh".into(),
        ));
    }
    state.rate_limiter.check("backup-create", &vm.id, 4, 300, now())?;
    let backup = Uuid::new_v4().to_string();
    let mock = state.hypervisor.simulated_backups();
    audit(
        &state.db,
        Some(&auth),
        &vm.id,
        "vm.backup.request",
        true,
        json!({"backup":backup,"mock":mock}),
    )?;
    state.db.with_connection(|conn| {
        let count = conn.execute(
            "INSERT INTO vm_backups(id,vm_id,domain_uuid,mock,created_at,origin,status)
             SELECT ?1,id,libvirt_uuid,?3,?4,'manual','queued' FROM vms
             WHERE id=?2 AND state='stopped' AND libvirt_uuid=?5
             AND NOT EXISTS(SELECT 1 FROM vm_backups WHERE vm_id=?2 AND mock=?3 AND status IN ('queued','running','verifying','checking'))",
            params![backup,vm.id,mock,now(),vm.libvirt_uuid],
        )?;
        if count != 1 {
            return Err(AppError::Conflict("a backup task is active or the domain changed".into()));
        }
        Ok(())
    })?;
    Ok(response(
        StatusCode::ACCEPTED,
        json!({"id":backup,"status":"queued"}),
    ))
}

pub async fn verify(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path((id, backup)): Path<(String, String)>,
    Json(input): Json<Confirmation>,
) -> AppResult<Response> {
    let vm = target(&state, &auth, &id, Some(&input.confirmation))?;
    let backup = Uuid::parse_str(&backup)
        .map_err(|_| AppError::Validation("a backup UUID is required".into()))?
        .to_string();
    let mock = state.hypervisor.simulated_backups();
    state
        .rate_limiter
        .check("backup-verify", &vm.id, 10, 300, now())?;
    audit(
        &state.db,
        Some(&auth),
        &vm.id,
        "vm.backup.verify.request",
        true,
        json!({"backup":backup,"mock":mock}),
    )?;
    state.db.with_connection(|conn| {
        let count = conn.execute(
            "UPDATE vm_backups SET status='verifying',message=NULL WHERE id=?1 AND vm_id=?2 AND mock=?3
             AND status IN ('complete','corrupt') AND sha256 IS NOT NULL
             AND NOT EXISTS(SELECT 1 FROM vm_backups WHERE vm_id=?2 AND mock=?3 AND status IN ('queued','running','verifying','checking'))",
            params![backup,vm.id,mock],
        )?;
        if count != 1 {
            return Err(AppError::Conflict("backup is unavailable or the VM has another backup task".into()));
        }
        Ok(())
    })?;
    Ok(response(
        StatusCode::ACCEPTED,
        json!({"id":backup,"status":"verifying"}),
    ))
}

fn schedule_due(db: &Database, mock: bool, timestamp: i64) -> AppResult<()> {
    let day = timestamp.div_euclid(86_400);
    let hour = timestamp.rem_euclid(86_400) / 3600;
    db.with_transaction(TransactionBehavior::Immediate, |tx| {
        let mut stmt = tx.prepare(
            "SELECT s.vm_id, v.libvirt_uuid, v.state FROM vm_backup_schedules s JOIN vms v ON v.id=s.vm_id
             WHERE s.enabled=1 AND s.mock=?1 AND s.hour_utc=?2 AND s.last_day<?3",
        )?;
        let rows = stmt
            .query_map(params![mock, hour, day], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (vm, uuid, power) in rows {
            tx.execute(
                "UPDATE vm_backup_schedules SET last_day=?2 WHERE vm_id=?1 AND mock=?3",
                params![vm, day, mock],
            )?;
            let stopped = power == "stopped" && uuid.is_some();
            let inserted = tx.execute(
                "INSERT INTO vm_backups(id,vm_id,domain_uuid,mock,created_at,origin,status,message)
                 VALUES(?1,?2,?3,?4,?5,'schedule',?6,?7) ON CONFLICT DO NOTHING",
                params![
                    Uuid::new_v4().to_string(),
                    vm,
                    uuid.unwrap_or_default(),
                    mock,
                    timestamp,
                    if stopped { "queued" } else { "failed" },
                    if stopped {
                        None
                    } else {
                        Some("Schedule skipped. The VM was not powered off or was not yet identified.")
                    }
                ],
            )?;
            if inserted == 0 {
                tx.execute(
                    "INSERT INTO vm_backups(id,vm_id,domain_uuid,mock,created_at,origin,status,message)
                     VALUES(?1,?2,'',?3,?4,'schedule','failed','Schedule skipped. Another backup task was active.')",
                    params![Uuid::new_v4().to_string(),vm,mock,timestamp],
                )?;
            }
        }
        Ok(())
    })
}

struct Task {
    id: String,
    vm: String,
    name: String,
    domain_uuid: String,
    verify: bool,
    size: Option<u64>,
    checksum: Option<String>,
}

fn claim(db: &Database, mock: bool) -> AppResult<Option<Task>> {
    db.with_transaction(TransactionBehavior::Immediate, |tx| {
        let result = tx
            .query_row(
                "SELECT b.id,b.vm_id,v.name,b.domain_uuid,b.status,b.size_bytes,b.sha256
             FROM vm_backups b JOIN vms v ON v.id=b.vm_id
             WHERE b.mock=?1 AND b.status IN ('queued','verifying') ORDER BY b.rowid LIMIT 1",
                [mock],
                |r| {
                    Ok(Task {
                        id: r.get(0)?,
                        vm: r.get(1)?,
                        name: r.get(2)?,
                        domain_uuid: r.get(3)?,
                        verify: r.get::<_, String>(4)? == "verifying",
                        size: r.get(5)?,
                        checksum: r.get(6)?,
                    })
                },
            )
            .optional()?;
        if let Some(task) = &result {
            tx.execute(
                "UPDATE vm_backups SET status=?1 WHERE id=?2",
                params![if task.verify { "checking" } else { "running" }, task.id],
            )?;
        }
        Ok(result)
    })
}

async fn perform(backend: &dyn Hypervisor, task: &Task) -> Result<DiskBackup, &'static str> {
    let id = Uuid::parse_str(&task.id).map_err(|_| "Invalid backup reference.")?;
    if task.verify {
        let actual = backend
            .read_backup(id)
            .await
            .map_err(|_| "Could not verify the backup. Check storage and permissions.")?;
        if Some(actual.size_bytes) != task.size || Some(&actual.sha256) != task.checksum.as_ref() {
            return Err("Backup size or SHA-256 differs. Preserve the file for inspection.");
        }
        return Ok(actual);
    }
    let expected = Uuid::parse_str(&task.domain_uuid).map_err(|_| "Missing domain UUID.")?;
    backend
        .create_backup(&task.name, expected, id)
        .await
        .map_err(|error| match error {
            HypervisorError::Conflict(_) => "Check power state, VM identity and available backup space.",
            HypervisorError::InvalidInput(_) => {
                "A managed system disk with a supported QCOW2 backing chain is required."
            }
            HypervisorError::Timeout(_) => "Backup exceeded the time limit. Check storage performance.",
            _ => "Disk export failed. Check libvirt, qemu-img, storage permissions and capacity.",
        })
}

// Select only older complete exports, and only after a new export is durable.
// Never age out a failed verification, a different backend's files or a
// different libvirt identity's copies. Policy edits are re-read each time.
fn next_excess(conn: &Connection, vm: &str, domain: &str, mock: bool) -> AppResult<Option<(String, String)>> {
    Ok(conn.query_row(
        "SELECT id,sha256 FROM vm_backups WHERE vm_id=?1 AND domain_uuid=?2 AND mock=?3 AND status='complete'
         ORDER BY rowid DESC LIMIT 1 OFFSET COALESCE(
            (SELECT retain FROM vm_backup_schedules WHERE vm_id=?1 AND mock=?3),7)",
        params![vm,domain,mock],
        |r| Ok((r.get(0)?,r.get(1)?)),
    ).optional()?)
}

async fn enforce_retention(db: &Database, backend: &dyn Hypervisor, task: &Task) -> AppResult<()> {
    let mock = backend.simulated_backups();
    loop {
        let old = db.with_transaction(TransactionBehavior::Immediate, |tx| {
            // If verification has been requested on the newest copy, avoid
            // pruning until a future successful export.
            let ready = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM vm_backups WHERE id=?1 AND status='complete')",
                [&task.id],
                |r| r.get::<_, bool>(0),
            )?;
            if !ready {
                return Ok(None);
            }
            let candidate = next_excess(tx, &task.vm, &task.domain_uuid, mock)?;
            if let Some((id, _)) = &candidate {
                tx.execute("UPDATE vm_backups SET status='retiring' WHERE id=?1", [id])?;
            }
            Ok(candidate)
        })?;
        let Some((old_id, hash)) = old else { return Ok(()) };
        let details = json!({"backup":old_id,"new_backup":task.id,"mock":mock});
        audit(
            db,
            None,
            &task.vm,
            "vm.backup.retention.request",
            true,
            details.clone(),
        )?;
        let id = Uuid::parse_str(&old_id).map_err(|_| AppError::Conflict("invalid backup UUID".into()))?;
        let removed = backend.prune_backup(id, &hash).await.is_ok();
        db.with_connection(|conn| {
            if removed {
                conn.execute("DELETE FROM vm_backups WHERE id=?1 AND status='retiring'",[&old_id])?;
            } else {
                conn.execute(
                    "UPDATE vm_backups SET status='corrupt',message='Retention halted. Verify the stored copy manually.'
                     WHERE id=?1 AND status='retiring'",[&old_id]
                )?;
            }
            Ok(())
        })?;
        audit(
            db,
            None,
            &task.vm,
            "vm.backup.retention.complete",
            removed,
            details,
        )?;
        if !removed {
            return Ok(());
        }
    }
}

async fn run_one(db: &Database, backend: &dyn Hypervisor) -> AppResult<bool> {
    let mock = backend.simulated_backups();
    let Some(task) = claim(db, mock)? else {
        return Ok(false);
    };
    let details = json!({"backup":task.id,"verify":task.verify,"mock":mock});
    audit(db, None, &task.vm, "vm.backup.start", true, details.clone())?;
    let result = perform(backend, &task).await;
    let saved = db.with_connection(|conn| {
        let changed = match &result {
            Ok(record) => conn.execute(
                "UPDATE vm_backups SET status='complete',size_bytes=?1,sha256=?2,verified_at=?3,message=NULL
                 WHERE id=?4 AND status IN ('running','checking')",
                params![record.size_bytes, record.sha256, now(), task.id],
            )?,
            Err(message) => conn.execute(
                "UPDATE vm_backups SET status=?1,message=?2 WHERE id=?3 AND status IN ('running','checking')",
                params![if task.verify { "corrupt" } else { "failed" }, message, task.id],
            )?,
        };
        Ok(changed == 1)
    })?;
    audit(
        db,
        None,
        &task.vm,
        "vm.backup.complete",
        saved && result.is_ok(),
        details,
    )?;
    if saved && !task.verify && result.is_ok() {
        enforce_retention(db, backend, &task).await?;
    }
    Ok(true)
}

fn recover(db: &Database, mock: bool) -> AppResult<()> {
    db.with_connection(|conn| {
        // A crash may have left a fully written file. Do not overwrite it or
        // trust it blindly. Preserve every file for operator inspection.
        conn.execute(
            "UPDATE vm_backups SET status=CASE status WHEN 'running' THEN 'failed' ELSE 'corrupt' END,
             message='Interrupted. Inspect backup storage before retrying.'
             WHERE mock=?1 AND status IN ('running','checking','retiring')",
            [mock],
        )?;
        Ok(())
    })
}

async fn schedule_loop(db: &Database, mock: bool) {
    // Copying and checking disks can take minutes. Keep schedule admission
    // independent of that work without ever running two exports at once.
    loop {
        if schedule_due(db, mock, now()).is_err() {
            tracing::warn!("backup scheduler could not publish due jobs");
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

async fn queue_loop(db: &Database, backend: &dyn Hypervisor) {
    let mut reconcile = true;
    loop {
        let tick = async {
            if reconcile {
                recover(db, backend.simulated_backups())?;
                reconcile = false;
            }
            run_one(db, backend).await
        }
        .await;
        match tick {
            Err(_) => {
                tracing::warn!("backup queue error; inspect database and audit storage");
                reconcile = true;
            }
            Ok(true) => continue,
            Ok(false) => {}
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

pub async fn worker(state: Arc<AppState>) {
    tokio::join!(
        schedule_loop(&state.db, state.hypervisor.simulated_backups()),
        queue_loop(&state.db, state.hypervisor.as_ref()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypervisor::{mock::MockHypervisor, CreateVmRequest, PowerAction};
    use serde_json::from_value;

    #[test]
    fn only_a_scoped_admin_session_can_manage_backups() {
        let mut auth = AuthContext {
            actor_type: "api_key",
            actor_id: "test".into(),
            admin: None,
            session_hash: None,
            permissions: vec!["*".into()],
            request_id: None,
            source_ip: None,
            user_agent: None,
        };
        assert!(authorize(&auth).is_err());
        auth.actor_type = "admin";
        auth.admin = Some(crate::models::Admin {
            id: "test".into(),
            username: "test".into(),
            enabled: true,
            role: AdminRole::ReadOnly,
            created_at: 0,
            updated_at: 0,
            last_login_at: None,
        });
        auth.session_hash = Some([0; 32]);
        assert!(authorize(&auth).is_err());
        auth.admin.as_mut().unwrap().role = AdminRole::Admin;
        auth.permissions = vec!["vms:read".into()];
        assert!(authorize(&auth).is_err());
        auth.permissions.push("vms:snapshots:write".into());
        assert!(authorize(&auth).is_ok());
        auth.session_hash = None;
        assert!(authorize(&auth).is_err());
    }

    fn fixture(uuid: Uuid) -> Database {
        let db = Database::open_in_memory().unwrap();
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO vms(id,name,hostname,state,vcpus,memory_mib,disk_gib,libvirt_uuid,created_at,updated_at)
                 VALUES('guest','backup-vm','guest','stopped',1,1024,8,?1,0,0)",[uuid.to_string()]
            )?;
            conn.execute("INSERT INTO vm_backup_schedules(vm_id,mock,enabled,hour_utc,retain) VALUES('guest',1,1,2,1)",[])?;
            Ok(())
        }).unwrap();
        db
    }

    fn count(db: &Database, status: &str) -> i64 {
        db.with_connection(|conn| {
            Ok(
                conn.query_row("SELECT COUNT(*) FROM vm_backups WHERE status=?1", [status], |r| {
                    r.get(0)
                })?,
            )
        })
        .unwrap()
    }

    #[test]
    fn daily_utc_schedule_runs_once_and_never_powers_off_or_replays() {
        let db = fixture(Uuid::new_v4());
        schedule_due(&db, true, 3600).unwrap();
        schedule_due(&db, false, 7200).unwrap();
        assert_eq!(count(&db, "queued"), 0);
        schedule_due(&db, true, 7200).unwrap();
        assert!(claim(&db, true).unwrap().is_some());
        recover(&db, true).unwrap();
        schedule_due(&db, true, 7220).unwrap();
        assert_eq!(count(&db, "queued"), 0);
        assert_eq!(count(&db, "failed"), 1);
        db.with_connection(|c| {
            c.execute("UPDATE vms SET state='running'", [])?;
            Ok(())
        })
        .unwrap();
        schedule_due(&db, true, 86400 + 7200).unwrap();
        assert_eq!(count(&db, "failed"), 2);
        assert_eq!(db.get_vm("guest").unwrap().unwrap().state, VmState::Running);
    }

    #[tokio::test]
    async fn failed_export_preserves_last_backup_and_retention_is_identity_bound() {
        let backend = MockHypervisor::new();
        let req: CreateVmRequest = from_value(json!({
            "name":"backup-vm","vcpus":1,"memory_mib":1024,"disk_gib":8,
            "image":{"kind":"blank"},"mac_address":"52:54:00:ab:cd:01","start":false
        }))
        .unwrap();
        let uuid = backend.create_vm(req).await.unwrap().uuid.unwrap();
        let db = fixture(uuid);
        let first = 7200;
        schedule_due(&db, true, first).unwrap();
        assert!(run_one(&db, &backend).await.unwrap());
        assert_eq!(count(&db, "complete"), 1);
        let id = db
            .with_connection(|c| Ok(c.query_row("SELECT id FROM vm_backups", [], |r| r.get::<_, String>(0))?))
            .unwrap();
        let old = Uuid::parse_str(&id).unwrap();
        let record = backend.read_backup(old).await.unwrap();
        assert!(backend.prune_backup(old, "wrong digest").await.is_err());
        assert!(backend
            .create_backup("backup-vm", Uuid::new_v4(), Uuid::new_v4())
            .await
            .is_err());
        assert!(backend.create_backup("backup-vm", uuid, old).await.is_err());
        backend.power("backup-vm", PowerAction::Start).await.unwrap();
        schedule_due(&db, true, first + 86400).unwrap();
        assert!(run_one(&db, &backend).await.unwrap());
        assert_eq!(count(&db, "failed"), 1);
        assert_eq!(backend.read_backup(old).await.unwrap(), record);
        db.with_connection(|c| {
            c.execute("UPDATE vm_backups SET status='verifying' WHERE id=?1", [&id])?;
            Ok(())
        })
        .unwrap();
        assert!(run_one(&db, &backend).await.unwrap());
        assert_eq!(count(&db, "complete"), 1);
        backend.power("backup-vm", PowerAction::Shutdown).await.unwrap();
        schedule_due(&db, true, first + 86400 * 2).unwrap();
        assert!(run_one(&db, &backend).await.unwrap());
        assert_eq!(count(&db, "complete"), 1);
        assert!(backend.read_backup(old).await.is_err());
        db.with_connection(|c| {
            c.execute(
                "UPDATE vm_backups SET status='verifying',sha256='changed' WHERE status='complete'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        assert!(run_one(&db, &backend).await.unwrap());
        assert_eq!(count(&db, "corrupt"), 1);
    }
}
