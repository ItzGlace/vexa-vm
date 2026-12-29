use super::*;
use crate::hypervisor::VmPowerState;
use std::time::Duration;
use tokio::time::{sleep, timeout};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retry {
    confirm: bool,
}

struct Run {
    domain_uuid: Uuid,
    generation: Uuid,
    windows: bool,
    revision: i64,
    status: String,
}

fn vm_for(state: &AppState, auth: &AuthContext, id: &str) -> AppResult<Vm> {
    authorize(auth)?;
    auth.require("vms:read")?;
    state
        .db
        .get_vm(id)?
        .ok_or_else(|| AppError::NotFound("VM".into()))
}

fn can_retry(auth: &AuthContext) -> bool {
    auth.allows("vms:power") && auth.allows("vms:password:write")
}

fn report(state: &AppState, auth: &AuthContext, vm: &Vm) -> AppResult<Json<Value>> {
    state.db.with_connection(|db| {
        let current = db
            .query_row(
                "SELECT platform, status, has_script FROM vm_provisioning WHERE vm_id=?1",
                [&vm.id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((platform, status, has_script)) = current else {
            return Ok(Json(json!({
                "status":"none", "platform":null, "retryable":false, "has_script":false, "events":[]
            })));
        };
        let mut query = db
            .prepare("SELECT at, status FROM provisioning_events WHERE vm_id=?1 ORDER BY id DESC LIMIT 50")?;
        let rows = query.query_map([&vm.id], |r| {
            Ok(json!({"at": r.get::<_, i64>(0)?, "status": r.get::<_, String>(1)?}))
        })?;
        let mut events = rows.collect::<Result<Vec<_>, _>>()?;
        events.reverse();
        let retryable = can_retry(auth)
            && vm.state == VmState::Running
            && has_script
            && matches!(status.as_str(), "failed" | "timed_out");
        Ok(Json(json!({
            "platform": platform, "status": status, "has_script": has_script, "events": events,
            "retryable":retryable,
        })))
    })
}

pub async fn status(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let vm = vm_for(&state, &auth, &id)?;
    report(&state, &auth, &vm)
}

fn verified_domain(expected: Option<&str>, current: Option<Uuid>, power: VmPowerState) -> AppResult<Uuid> {
    expected
        .and_then(|value| Uuid::parse_str(value).ok())
        .filter(|id| !id.is_nil() && Some(*id) == current && power == VmPowerState::Running)
        .ok_or_else(|| AppError::Conflict("the running domain does not match this VM".into()))
}

async fn active_run(state: &AppState, vm: &Vm) -> AppResult<Run> {
    if vm.state != VmState::Running {
        return Err(AppError::Conflict(
            "start the VM before contacting its guest agent".into(),
        ));
    }
    let entry = state.db.with_connection(|db| {
        db.query_row(
            "SELECT generation, platform, revision, status FROM vm_provisioning
             WHERE vm_id=?1 AND has_script=1 AND status IN ('seeded','running','succeeded','failed','timed_out')",
            [&vm.id], |row| Ok((
                row.get::<_, String>(0)?, row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?, row.get::<_, String>(3)?,
            )),
        ).optional()?.ok_or_else(|| AppError::Conflict("no first-boot script was delivered to this VM".into()))
    })?;
    let current = state.hypervisor.get_vm(&vm.name).await?;
    Ok(Run {
        domain_uuid: verified_domain(vm.libvirt_uuid.as_deref(), current.uuid, current.state)?,
        generation: Uuid::parse_str(&entry.0).map_err(|_| invalid("invalid provisioning generation"))?,
        windows: entry.1 == "windows",
        revision: entry.2,
        status: entry.3,
    })
}

fn transition(db: &Database, run: &Run, status: &str) -> AppResult<()> {
    db.with_connection(|db| {
        if db.execute(
            "UPDATE vm_provisioning SET status=?3, revision=revision+1 WHERE generation=?1 AND revision=?2",
            params![run.generation.to_string(), run.revision, status],
        )? != 1
        {
            return Err(AppError::Conflict(
                "provisioning has changed, refresh and try again".into(),
            ));
        }
        Ok(())
    })
}

fn unavailable() -> AppError {
    AppError::Conflict(
        "could not confirm first-boot status. Check that QEMU Guest Agent and the guest script are available"
            .into(),
    )
}

async fn command(state: &AppState, run: &Run, payload: Value) -> AppResult<Value> {
    // A name can be reassigned between verification, dispatch and polling.
    let domain = run.domain_uuid.to_string();
    // A guest may supply arbitrary error descriptions. Never forward them to
    // audit, tracing, job details or the browser.
    let mut result = timeout(
        Duration::from_secs(10),
        state.hypervisor.guest_agent_command(&domain, payload),
    )
    .await
    .map_err(|_| unavailable())?
    .map_err(|_| unavailable())?;
    result.get_mut("return").map(Value::take).ok_or_else(unavailable)
}

async fn dispatch(state: &AppState, run: &Run, retry: bool) -> AppResult<u64> {
    let payload = scripts::agent_command(run.windows, &run.generation.to_string(), retry);
    command(state, run, payload).await?["pid"]
        .as_u64()
        .filter(|pid| *pid > 0)
        .ok_or_else(unavailable)
}

async fn exit_code(state: &AppState, run: &Run, pid: u64) -> AppResult<Option<i64>> {
    let reply = command(
        state,
        run,
        json!({
            "execute":"guest-exec-status", "arguments":{"pid":pid},
        }),
    )
    .await?;
    match reply["exited"].as_bool() {
        Some(false) => Ok(None),
        Some(true) => reply["exitcode"].as_i64().map(Some).ok_or_else(unavailable),
        None => Err(unavailable()),
    }
}

fn from_exit(code: i64) -> AppResult<&'static str> {
    match code {
        20 => Ok("seeded"),
        21 => Ok("running"),
        22 => Ok("succeeded"),
        23 => Ok("failed"),
        24 => Ok("timed_out"),
        _ => Err(unavailable()),
    }
}

async fn observe(state: &AppState, run: &Run) -> AppResult<&'static str> {
    let pid = dispatch(state, run, false).await?;
    for _ in 0..20 {
        sleep(Duration::from_millis(200)).await;
        if let Some(code) = exit_code(state, run, pid).await? {
            return from_exit(code);
        }
    }
    Err(unavailable())
}

pub async fn probe(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(_): Json<Probe>,
) -> AppResult<Json<Value>> {
    let vm = vm_for(&state, &auth, &id)?;
    let run = active_run(&state, &vm).await?;
    let observed = observe(&state, &run).await;
    audit(
        &state,
        &auth,
        "provisioning.probe",
        "vm",
        &vm.id,
        observed.is_ok(),
    )?;
    transition(&state.db, &run, observed?)?;
    report(&state, &auth, &vm)
}

pub async fn retry(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(input): Json<Retry>,
) -> AppResult<Json<Value>> {
    let vm = vm_for(&state, &auth, &id)?;
    if !can_retry(&auth) {
        return Err(AppError::Forbidden);
    }
    if !input.confirm {
        return Err(invalid("confirm that the first-boot script is safe to retry"));
    }
    let run = active_run(&state, &vm).await?;
    if !matches!(run.status.as_str(), "failed" | "timed_out") || observe(&state, &run).await? != run.status {
        return Err(AppError::Conflict(
            "only a confirmed failed script can be retried".into(),
        ));
    }
    // Reserve a single attempt before dispatch. An ambiguous disconnect must
    // never cause an automatic retry. An explicit probe can recover the state.
    audit(&state, &auth, "provisioning.retry.requested", "vm", &vm.id, true)?;
    transition(&state.db, &run, "running")?;
    let dispatched = dispatch(&state, &run, true).await;
    audit(
        &state,
        &auth,
        "provisioning.retry.dispatch",
        "vm",
        &vm.id,
        dispatched.is_ok(),
    )?;
    let pid = dispatched?;
    let response = report(&state, &auth, &vm)?;
    tokio::spawn(async move {
        // Reap the guest-agent process for retries. A status refresh also
        // works after a panel restart because the marker lives in the guest.
        for _ in 0..1450 {
            sleep(Duration::from_secs(5)).await;
            let Ok(current) = active_run(&state, &vm).await else {
                break;
            };
            if current.generation != run.generation || current.domain_uuid != run.domain_uuid {
                break;
            }
            match exit_code(&state, &run, pid).await {
                Ok(None) => continue,
                Ok(Some(_)) => {
                    if let Ok(next) = observe(&state, &current).await {
                        let _ = transition(&state.db, &current, next);
                    }
                }
                Err(_) => {}
            }
            break;
        }
    });
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_target_requires_a_matching_non_nil_running_domain() {
        let domain = Uuid::new_v4();
        let expected = domain.to_string().to_uppercase();
        let running = VmPowerState::Running;
        let verified = verified_domain(Some(&expected), Some(domain), running).unwrap();
        assert_eq!(verified.to_string(), domain.to_string());
        assert!(verified_domain(Some(&expected), Some(Uuid::new_v4()), running).is_err());
        assert!(verified_domain(Some(&expected), None, running).is_err());
        assert!(verified_domain(None, Some(domain), running).is_err());
        assert!(verified_domain(Some("guest-name"), Some(domain), running).is_err());
        assert!(verified_domain(Some(&Uuid::nil().to_string()), Some(Uuid::nil()), running).is_err());
        assert!(verified_domain(Some(&expected), Some(domain), VmPowerState::ShutOff).is_err());
    }
}
