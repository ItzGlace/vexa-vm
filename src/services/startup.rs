//! Explicit, once-per-host-boot scheduling. This never changes libvirt autostart.
//! All power actions go through the existing durable queue and network policy path.
use std::{sync::Arc, time::Duration};

use axum::{
    extract::{Path, State},
    Extension, Json,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    db::{require_node_open, Database},
    error::{AppError, AppResult},
    hypervisor::{PowerAction, VmPowerState},
    models::{Job, JobStatus, NewAuditEvent, NewJob, Vm, VmState},
    routes::auth::AuthContext,
    state::AppState,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    vm_id: String,
    enabled: bool,
    order: u16,
    delay_seconds: u16,
    revision: i64,
}

impl Policy {
    fn validate(&self, vm_id: &str) -> AppResult<()> {
        if self.vm_id != vm_id {
            return Err(AppError::Conflict(
                "The VM identity changed. Refresh before editing.".into(),
            ));
        }
        if !(1..=999).contains(&self.order) || self.delay_seconds > 600 {
            return Err(AppError::Validation(
                "Use startup order 1–999 and a delay of 0–600 seconds.".into(),
            ));
        }
        Ok(())
    }
}

fn may_edit(auth: &AuthContext) -> bool {
    ["vms:read", "vms:power", "vms:edit", "settings:write"]
        .iter()
        .all(|p| auth.allows(p))
}

fn vm(db: &Database, id: &str) -> AppResult<Vm> {
    db.get_vm(id)?.ok_or_else(|| AppError::NotFound("VM".into()))
}

// A missing boot identity is never replaced by a process ID or wall clock.
fn boot_id() -> Option<String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Uuid::parse_str(text.trim()).ok().map(|id| id.to_string())
}

fn boot_window() -> bool {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .is_some_and(|seconds| (0.0..7200.0).contains(&seconds))
}

fn read_policy(conn: &Connection, id: &str) -> AppResult<Policy> {
    Ok(conn
        .query_row(
            "SELECT enabled, priority, delay, revision FROM vm_startup WHERE vm_id = ?1",
            [id],
            |r| {
                Ok(Policy {
                    vm_id: id.into(),
                    enabled: r.get(0)?,
                    order: r.get(1)?,
                    delay_seconds: r.get(2)?,
                    revision: r.get(3)?,
                })
            },
        )
        .optional()?
        .unwrap_or_else(|| Policy {
            vm_id: id.into(),
            enabled: false,
            order: 100,
            delay_seconds: 0,
            revision: 0,
        }))
}

async fn unavailable(state: &AppState, guest: &Vm) -> Option<&'static str> {
    if boot_id().is_none() {
        return Some("Linux host boot identity is unavailable.");
    }
    if guest.autostart {
        return Some("Turn off libvirt autostart first.");
    }
    let Ok(info) = state.hypervisor.get_vm(&guest.name).await else {
        return Some("The hypervisor could not verify this domain.");
    };
    if info.autostart {
        return Some("Turn off libvirt autostart first.");
    }
    let domain = guest
        .libvirt_uuid
        .as_deref()
        .and_then(|id| Uuid::parse_str(id).ok());
    if !info.persistent || domain.is_none() || info.uuid != domain {
        return Some("Refresh inventory and verify the persistent domain identity.");
    }
    None
}

fn view(policy: &Policy, auth: &AuthContext, unavailable: Option<&str>) -> Json<Value> {
    Json(json!({
        "vm_id":policy.vm_id, "enabled":policy.enabled, "order":policy.order,
        "delay_seconds":policy.delay_seconds, "revision":policy.revision,
        "can_edit":may_edit(auth), "unavailable":unavailable,
    }))
}

pub async fn get(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.require("vms:read")?;
    let guest = vm(&state.db, &id)?;
    let policy = state.db.with_connection(|c| read_policy(c, &guest.id))?;
    Ok(view(&policy, &auth, unavailable(&state, &guest).await))
}

pub async fn set(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(change): Json<Policy>,
) -> AppResult<Json<Value>> {
    if !may_edit(&auth) {
        return Err(AppError::Forbidden);
    }
    let guest = vm(&state.db, &id)?;
    change.validate(&guest.id)?;
    let reason = unavailable(&state, &guest).await;
    if change.enabled {
        if let Some(reason) = reason {
            return Err(AppError::Conflict(reason.into()));
        }
    }
    let boot = boot_id().unwrap_or_default();
    if change.enabled && boot.is_empty() {
        return Err(AppError::Conflict(
            "The host boot identity is unavailable.".into(),
        ));
    }
    let policy=state.db.with_transaction(TransactionBehavior::Immediate,|tx|{
        let old=read_policy(tx,&guest.id)?;
        if change.revision != old.revision {return Err(AppError::Conflict("Startup policy changed. Reload before saving.".into()));}
        tx.execute(
            "INSERT INTO vm_startup(vm_id,domain_id,enabled,priority,delay,revision,last_boot)
             VALUES(?1,?2,?3,?4,?5,1,?6)
             ON CONFLICT(vm_id) DO UPDATE SET domain_id=excluded.domain_id,enabled=excluded.enabled,
             priority=excluded.priority,delay=excluded.delay,revision=revision+1,last_boot=excluded.last_boot",
             params![guest.id,guest.libvirt_uuid.as_deref().unwrap_or(""),change.enabled,change.order,change.delay_seconds,boot],
        )?;
        tx.execute(
            "INSERT INTO audit_log(occurred_at,actor_type,actor_id,action,resource_type,resource_id,request_id,source_ip,user_agent,success,details_json)
             VALUES(unixepoch(),?1,?2,'vm.startup.update','vm',?3,?4,?5,?6,1,?7)",
             params![auth.actor_type,auth.actor_id,guest.id,auth.request_id,auth.source_ip,auth.user_agent,
                    json!({"enabled":change.enabled,"order":change.order,"delay_seconds":change.delay_seconds}).to_string()],
        )?;
        read_policy(tx,&guest.id)
    })?;
    Ok(view(&policy, &auth, reason))
}

// Consume the boot plan before waiting. A daemon restart, crash or maintenance
// window cannot cause a delayed or duplicate launch later in this same boot.
fn claim_plan(db: &Database, boot: &str) -> AppResult<Vec<Policy>> {
    db.with_transaction(TransactionBehavior::Immediate, |tx| {
        let mut stmt = tx.prepare(
            "SELECT vm_id,enabled,priority,delay,revision FROM vm_startup
             WHERE enabled=1 AND last_boot<>?1 ORDER BY priority, vm_id",
        )?;
        let policies = stmt
            .query_map([boot], |r| {
                Ok(Policy {
                    vm_id: r.get(0)?,
                    enabled: r.get(1)?,
                    order: r.get(2)?,
                    delay_seconds: r.get(3)?,
                    revision: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        tx.execute(
            "UPDATE vm_startup SET last_boot=?1, claimed_at=unixepoch() WHERE enabled=1 AND last_boot<>?1",
            [boot],
        )?;
        Ok(policies)
    })
}

fn blocked() -> AppError {
    AppError::Conflict("Scheduled start skipped. Check the policy, maintenance, autostart, VM identity, power state and pending jobs.".into())
}

fn still_permitted(
    db: &Database,
    guest: &Vm,
    boot: &str,
    revision: i64,
    current_job: Option<&str>,
) -> AppResult<()> {
    if guest.autostart
        || guest
            .metadata
            .pointer("/maintenance/enabled")
            .and_then(Value::as_bool)
            == Some(true)
        || matches!(
            guest.state,
            VmState::Creating | VmState::Reinstalling | VmState::Migrating | VmState::Error
        )
    {
        return Err(blocked());
    }
    db.with_connection(|conn| {
        require_node_open(conn)?;
        // A manual stop or reinstall during an earlier guest's delay wins even
        // if its job has already finished when we reach this guest.
        let valid: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM vm_startup s JOIN vms v ON v.id=s.vm_id
                WHERE s.vm_id=?1 AND s.enabled=1 AND s.last_boot=?2 AND s.revision=?3
                  AND s.domain_id=v.libvirt_uuid AND v.autostart=0
                  AND NOT EXISTS(
                      SELECT 1 FROM jobs j WHERE j.vm_id=s.vm_id AND j.id<>?4 AND (
                          j.status IN ('queued','running') OR
                          (j.kind IN ('vm.power','vm.reinstall','vm.delete') AND j.updated_at>=s.claimed_at)
                      )
                  )
             )",
            params![guest.id, boot, revision, current_job.unwrap_or("")],
            |r| r.get(0),
        )?;
        if !valid {
            return Err(blocked());
        }
        Ok(())
    })
}

async fn eligible(
    state: &AppState,
    id: &str,
    boot: &str,
    revision: i64,
    current_job: Option<&str>,
) -> AppResult<()> {
    if !boot_window() || boot_id().as_deref() != Some(boot) {
        return Err(blocked());
    }
    let guest = vm(&state.db, id)?;
    let info = state.hypervisor.get_vm(&guest.name).await?;
    if info.state != VmPowerState::ShutOff
        || info.autostart
        || !info.persistent
        || info.uuid.is_none()
        || info.uuid
            != guest
                .libvirt_uuid
                .as_deref()
                .and_then(|value| Uuid::parse_str(value).ok())
    {
        return Err(blocked());
    }
    still_permitted(&state.db, &guest, boot, revision, current_job)
}

pub async fn verify_job(state: &AppState, job: &Job) -> AppResult<()> {
    let Some(marker) = job.payload.get("startup") else {
        return Ok(());
    };
    let boot = marker.get("boot").and_then(Value::as_str).ok_or_else(blocked)?;
    let revision = marker
        .get("revision")
        .and_then(Value::as_i64)
        .ok_or_else(blocked)?;
    eligible(
        state,
        job.vm_id.as_deref().ok_or_else(blocked)?,
        boot,
        revision,
        Some(&job.id),
    )
    .await
}

fn record(db: &Database, policy: &Policy, action: &str, success: bool) -> AppResult<()> {
    db.append_audit(&NewAuditEvent {
        actor_type: "system".into(),
        actor_id: Some("ordered-startup".into()),
        action: action.into(),
        resource_type: "vm".into(),
        resource_id: Some(policy.vm_id.clone()),
        request_id: None,
        source_ip: None,
        user_agent: None,
        success,
        details: json!({"order":policy.order,"delay_seconds":policy.delay_seconds}),
    })?;
    Ok(())
}

async fn run(state: &AppState) -> AppResult<()> {
    let Some(boot) = boot_id() else {
        return Ok(());
    };
    let plan = claim_plan(&state.db, &boot)?;
    for policy in plan {
        if !boot_window() || state.db.with_connection(require_node_open).is_err() {
            record(&state.db, &policy, "vm.startup.skipped", false)?;
            break;
        }
        tokio::time::sleep(Duration::from_secs(policy.delay_seconds.into())).await;
        if eligible(state, &policy.vm_id, &boot, policy.revision, None)
            .await
            .is_err()
        {
            record(&state.db, &policy, "vm.startup.skipped", false)?;
            continue;
        }
        record(&state.db, &policy, "vm.startup.request", true)?;
        let job = state.db.enqueue_job(&NewJob {
            kind: "vm.power".into(),
            vm_id: Some(policy.vm_id.clone()),
            payload: json!({"action":PowerAction::Start,"startup":{"boot":boot,"revision":policy.revision}}),
            idempotency_key: None,
            max_attempts: 1,
            run_after: None,
            actor_type: Some("system".into()),
            actor_id: Some("ordered-startup".into()),
        })?;
        // Only one outstanding start at a time, even on a slow node.
        loop {
            if !boot_window() {
                return Ok(());
            }
            let Some(job) = state.db.get_job(&job.id)? else {
                return Err(blocked());
            };
            if !matches!(job.status, JobStatus::Running | JobStatus::Queued) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    Ok(())
}

pub async fn worker(state: Arc<AppState>) {
    if let Err(error) = run(&state).await {
        tracing::warn!(%error,"ordered startup stopped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::NewVm;

    fn add_guest(db: &Database, name: &str, order: u16, enabled: bool) -> Vm {
        let spec: NewVm = serde_json::from_value(json!({
            "name":name, "hostname":format!("{name}.example.test"),"vcpus":1,"memory_mib":512,
            "disk_gib":20,"firmware":"bios"
        }))
        .unwrap();
        let guest = db.create_vm(&spec).unwrap();
        db.with_connection(|conn| {
            conn.execute(
                "UPDATE vms SET libvirt_uuid=id, state='stopped' WHERE id=?1",
                [&guest.id],
            )?;
            conn.execute(
                "INSERT INTO vm_startup(vm_id,domain_id,enabled,priority,delay,revision,last_boot)
                          VALUES(?1,?1,?2,?3,30,1,'first')",
                params![guest.id, enabled, order],
            )?;
            Ok(())
        })
        .unwrap();
        vm(db, &guest.id).unwrap()
    }

    #[test]
    fn plans_are_opt_in_ordered_and_consumed_once_per_boot() {
        let db = Database::open_in_memory().unwrap();
        let web = add_guest(&db, "web", 20, true);
        let data = add_guest(&db, "data", 10, true);
        add_guest(&db, "manual", 1, false);
        assert!(claim_plan(&db, "first").unwrap().is_empty());
        let plan = claim_plan(&db, "second").unwrap();
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[0].vm_id, data.id);
        assert_eq!(plan[1].vm_id, web.id);
        assert_eq!(plan[1].delay_seconds, 30);
        assert!(claim_plan(&db, "second").unwrap().is_empty());
        assert_eq!(claim_plan(&db, "third").unwrap().len(), 2);
        assert!(!vm(&db, &web.id).unwrap().autostart);
    }

    #[test]
    fn guard_rejects_stale_policy_wrong_boot_maintenance_and_autostart() {
        let db = Database::open_in_memory().unwrap();
        let mut guest = add_guest(&db, "web", 20, true);
        claim_plan(&db, "second").unwrap();
        still_permitted(&db, &guest, "second", 1, None).unwrap();
        assert!(still_permitted(&db, &guest, "first", 1, None).is_err());
        assert!(still_permitted(&db, &guest, "second", 2, None).is_err());
        guest.autostart = true;
        assert!(still_permitted(&db, &guest, "second", 1, None).is_err());
        guest.autostart = false;
        guest.metadata = json!({"maintenance":{"enabled":true}});
        assert!(still_permitted(&db, &guest, "second", 1, None).is_err());
        guest.metadata = json!({});
        db.with_connection(|conn| {
            conn.execute("INSERT INTO node_maintenance VALUES(1,1,'work',1,0)", [])?;
            Ok(())
        })
        .unwrap();
        assert!(still_permitted(&db, &guest, "second", 1, None).is_err());
    }

    #[test]
    fn operator_power_change_during_delay_takes_precedence() {
        let db = Database::open_in_memory().unwrap();
        let guest = add_guest(&db, "web", 20, true);
        claim_plan(&db, "second").unwrap();
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO jobs(id,kind,vm_id,status,run_after,created_at,updated_at)
                 VALUES('manual','vm.power',?1,'succeeded',unixepoch(),unixepoch(),unixepoch())",
                [&guest.id],
            )?;
            Ok(())
        })
        .unwrap();
        assert!(still_permitted(&db, &guest, "second", 1, None).is_err());
    }

    #[test]
    fn rejects_invalid_order_delay_and_wrong_identity() {
        let mut policy = Policy {
            vm_id: "abc".into(),
            enabled: true,
            order: 999,
            delay_seconds: 600,
            revision: 0,
        };
        policy.validate("abc").unwrap();
        assert!(policy.validate("other").is_err());
        policy.order = 0;
        assert!(policy.validate("abc").is_err());
        policy.order = 10;
        policy.delay_seconds = 601;
        assert!(policy.validate("abc").is_err());
    }
}
