//! Read-only evaluation of existing samples. No alert changes a VM or resets traffic.
//! Network delivery happens after commit, never under the shared database mutex.
use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{extract::State, Extension, Json};
use chrono::Utc;
use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;

use crate::{
    config::HypervisorMode,
    db::Database,
    error::{AppError, AppResult},
    models::AdminRole,
    routes::auth::AuthContext,
    services::iso_download::{resolve_public_targets, validate_source_url},
    state::AppState,
};

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    revision: i64,
    // PUT replaces the entire policy. Require explicit null to disable each rule.
    #[serde(deserialize_with = "Option::deserialize")]
    host_cpu: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    host_memory: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    host_storage: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    vm_cpu: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    vm_traffic: Option<u8>,
}

impl Policy {
    fn read(db: &Connection) -> AppResult<Self> {
        Ok(db.query_row(
            "SELECT revision, host_cpu, host_memory, host_storage, vm_cpu, vm_traffic
             FROM alert_policy WHERE id = 1",
            [],
            |row| {
                Ok(Self {
                    revision: row.get(0)?,
                    host_cpu: row.get(1)?,
                    host_memory: row.get(2)?,
                    host_storage: row.get(3)?,
                    vm_cpu: row.get(4)?,
                    vm_traffic: row.get(5)?,
                })
            },
        )?)
    }

    fn save(&self, db: &Database, auth: &AuthContext, now: i64) -> AppResult<()> {
        authorize(auth)?;
        auth.require("settings:write")?;
        let limits = [
            self.host_cpu,
            self.host_memory,
            self.host_storage,
            self.vm_cpu,
            self.vm_traffic,
        ];
        if self.revision < 0 || limits.iter().flatten().any(|n| !(1..=100).contains(n)) {
            return Err(AppError::Validation(
                "Use whole percentages from 1 to 100, or null to disable".into(),
            ));
        }
        db.with_transaction(TransactionBehavior::Immediate, |tx| {
            let previous = Self::read(tx)?;
            let changed = tx.execute(
                "UPDATE alert_policy SET revision = revision + 1, host_cpu = ?1, host_memory = ?2,
                    host_storage = ?3, vm_cpu = ?4, vm_traffic = ?5 WHERE revision = ?6 AND id = 1",
                params![
                    self.host_cpu,
                    self.host_memory,
                    self.host_storage,
                    self.vm_cpu,
                    self.vm_traffic,
                    self.revision
                ],
            )?;
            if changed != 1 {
                return Err(AppError::Conflict(
                    "Alert thresholds changed. Reload before editing.".into(),
                ));
            }
            tx.execute(
                "INSERT INTO audit_log (occurred_at, actor_type, actor_id, action, resource_type,
                    request_id, source_ip, user_agent, success, details_json)
                 VALUES (?1, ?2, ?3, 'alerts.configure', 'alert_policy', ?4, ?5, ?6, 1, ?7)",
                params![
                    now,
                    auth.actor_type,
                    auth.actor_id,
                    auth.request_id,
                    auth.source_ip,
                    auth.user_agent,
                    json!({"previous": previous, "current": Self::read(tx)?}).to_string()
                ],
            )?;
            Ok(())
        })
    }
}

fn authorize(auth: &AuthContext) -> AppResult<()> {
    if auth.session_hash.is_none()
        || !auth.admin.as_ref().is_some_and(|admin| {
            admin.enabled && matches!(admin.role, AdminRole::Admin | AdminRole::SuperAdmin)
        })
    {
        return Err(AppError::Forbidden);
    }
    auth.require("host:read")?;
    auth.require("vms:read")?;
    auth.require("settings:read")
}

fn fresh_since(state: &AppState, now: i64) -> AppResult<i64> {
    let interval = state
        .setting_u64("general", "sample_interval_seconds")?
        .unwrap_or(state.config.metrics_interval.as_secs())
        .clamp(5, 3600);
    Ok(now - (3 * interval as i64).max(60))
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> AppResult<Json<Value>> {
    authorize(&auth)?;
    let since = fresh_since(&state, Utc::now().timestamp())?;
    let (_, notifications) = Webhook::configured(state.config.hypervisor_mode);
    state.db.with_connection(|db| {
        let active_count: i64 = db.query_row(
            "SELECT COUNT(*) FROM threshold_alerts WHERE closed_at IS NULL", [], |r| r.get(0)
        )?;
        let mut rows = db.prepare(
            "SELECT id, metric, vm_id, vm_name, threshold, value, sampled_at, opened_at, closed_at, reason
             FROM threshold_alerts ORDER BY closed_at IS NULL DESC, COALESCE(closed_at, opened_at) DESC, id DESC LIMIT 50",
        )?;
        let alerts = rows.query_map([], |row| {
            let closed: Option<i64> = row.get(8)?;
            let sampled: i64 = row.get(6)?;
            Ok(json!({
                "id": row.get::<_,i64>(0)?,
                "metric": row.get::<_,String>(1)?,
                "vm_id": row.get::<_,Option<String>>(2)?,
                "vm_name": row.get::<_,Option<String>>(3)?,
                "threshold": row.get::<_,u8>(4)?,
                "value": row.get::<_,f64>(5)?,
                "sampled_at": sampled, "opened_at": row.get::<_,i64>(7)?,
                "closed_at": closed, "reason": row.get::<_,Option<String>>(9)?,
                "stale": closed.is_none() && sampled < since,
            }))
        })?.collect::<Result<Vec<_>,_>>()?;
        Ok(Json(json!({"policy": Policy::read(db)?, "can_write": auth.allows("settings:write"),
            "active_count": active_count, "alerts": alerts, "notifications": notifications})))
    })
}

pub async fn configure(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(policy): Json<Policy>,
) -> AppResult<Json<Value>> {
    policy.save(&state.db, &auth, Utc::now().timestamp())?;
    list(State(state), Extension(auth)).await
}

#[derive(Serialize)]
struct Transition {
    id: i64,
    metric: String,
    vm_id: Option<String>,
    threshold: u8,
    value: f64,
    sampled_at: i64,
    // None on open. A stale measurement never generates a recovery.
    reason: Option<&'static str>,
}

struct Evaluation<'a> {
    db: &'a Connection,
    now: i64,
    active: HashMap<(String, Option<String>), Transition>,
    events: Vec<Transition>,
}

impl Evaluation<'_> {
    fn close(&mut self, mut event: Transition, reason: &'static str) -> AppResult<()> {
        self.db.execute(
            "UPDATE threshold_alerts SET closed_at = ?1, reason = ?2, value = ?3, sampled_at = ?4 WHERE id = ?5",
            params![self.now, reason, event.value, event.sampled_at, event.id],
        )?;
        event.reason = Some(reason);
        self.events.push(event);
        Ok(())
    }

    fn observe(
        &mut self,
        subject: Option<(&str, &str)>,
        metric: &str,
        limit: Option<u8>,
        sample: Option<(i64, f64)>,
        inapplicable: Option<&'static str>,
    ) -> AppResult<()> {
        let vm_id = subject.map(|(id, _)| id.to_owned());
        let key = (metric.to_owned(), vm_id);
        let sample = sample.filter(|(_, val)| val.is_finite());
        if let Some(mut event) = self.active.remove(&key) {
            if limit.is_none() {
                return self.close(event, "disabled");
            }
            if let Some(reason) = inapplicable {
                return self.close(event, reason);
            }
            if limit != Some(event.threshold) {
                self.close(event, "changed")?;
            } else {
                if let Some((at, value)) = sample {
                    if at < event.sampled_at || (at == event.sampled_at && value == event.value) {
                        return Ok(());
                    }
                    event.value = value;
                    event.sampled_at = at;
                    if value < f64::from(event.threshold) {
                        return self.close(event, "recovered");
                    }
                    self.db.execute(
                        "UPDATE threshold_alerts SET value = ?1, sampled_at = ?2 WHERE id = ?3",
                        params![value, at, event.id],
                    )?;
                }
                return Ok(());
            }
        }
        if let (Some(threshold), Some((at, value)), None) = (limit, sample, inapplicable) {
            if value >= f64::from(threshold) {
                self.db.execute(
                    "INSERT INTO threshold_alerts (metric, vm_id, vm_name, threshold, value, sampled_at, opened_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![metric, key.1, subject.map(|(_,name)| name), threshold, value, at, self.now],
                )?;
                self.events.push(Transition {
                    id: self.db.last_insert_rowid(),
                    metric: key.0,
                    vm_id: key.1,
                    threshold,
                    value,
                    sampled_at: at,
                    reason: None,
                });
            }
        }
        Ok(())
    }
}

fn evaluate(db: &Database, now: i64, since: i64) -> AppResult<Vec<Transition>> {
    db.with_transaction(TransactionBehavior::Immediate, |tx| {
        let policy = Policy::read(tx)?;
        let mut open = tx.prepare(
            "SELECT id, metric, vm_id, threshold, value, sampled_at FROM threshold_alerts WHERE closed_at IS NULL",
        )?;
        let active = open.query_map([], |row| {
            let event = Transition {
                id: row.get(0)?, metric: row.get(1)?, vm_id: row.get(2)?, threshold: row.get(3)?,
                value: row.get(4)?, sampled_at: row.get(5)?, reason: None,
            };
            Ok(((event.metric.clone(), event.vm_id.clone()), event))
        })?.collect::<Result<HashMap<_,_>,_>>()?;
        let mut run = Evaluation { db: tx, now, active, events: Vec::new() };
        let host: Option<(i64,f64,Option<f64>,Option<f64>)> = tx.query_row(
            "SELECT sampled_at, cpu_percent, 100.0 * memory_used_bytes / NULLIF(memory_total_bytes, 0),
                    100.0 * disk_used_bytes / NULLIF(disk_total_bytes, 0)
             FROM host_metrics WHERE sampled_at BETWEEN ?1 AND ?2 ORDER BY sampled_at DESC LIMIT 1",
            params![since, now], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).optional()?;
        run.observe(None, "host_cpu", policy.host_cpu, host.map(|h| (h.0, h.1)), None)?;
        run.observe(None, "host_memory", policy.host_memory, host.and_then(|h| h.2.map(|v| (h.0,v))), None)?;
        run.observe(None, "host_storage", policy.host_storage, host.and_then(|h| h.3.map(|v| (h.0,v))), None)?;

        if policy.vm_cpu.is_some() || policy.vm_traffic.is_some() || !run.active.is_empty() {
            // One indexed latest-sample lookup per VM. Read live counters for the
            // quota comparison so resets and quota changes take effect immediately.
            let mut vms = tx.prepare(
                "SELECT v.id, v.name, v.state, m.sampled_at, m.cpu_percent,
                        100.0 * v.traffic_used_bytes / NULLIF(v.traffic_limit_bytes, 0)
                 FROM vms v LEFT JOIN vm_metrics m ON m.id = (
                    SELECT id FROM vm_metrics WHERE vm_id = v.id AND sampled_at BETWEEN ?1 AND ?2
                    ORDER BY sampled_at DESC LIMIT 1
                 )",
            )?;
            let mut rows = vms.query(params![since, now])?;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let name: String = row.get(1)?;
                let subject = Some((id.as_str(),name.as_str()));
                let state: String = row.get(2)?;
                let at: Option<i64> = row.get(3)?;
                let cpu: Option<f64> = row.get(4)?;
                let used: Option<f64> = row.get(5)?;
                run.observe(subject, "vm_cpu", policy.vm_cpu, at.zip(cpu).filter(|_| state == "running"),
                    (state == "stopped").then_some("stopped"))?;
                run.observe(subject, "vm_traffic", policy.vm_traffic, used.map(|v| (now,v)),
                    used.is_none().then_some("unlimited"))?;
            }
        }
        for (_, lost) in std::mem::take(&mut run.active) {
            run.close(lost, "removed")?;
        }
        tx.execute("DELETE FROM threshold_alerts WHERE closed_at < ?1", [now - 30 * 86400])?;
        Ok(run.events)
    })
}

// The destination and signing key are available only to the service operator.
// No panel, API or guest input can change the target or request headers.
struct Webhook {
    url: url::Url,
    key: String,
}

impl Webhook {
    fn configured(mode: HypervisorMode) -> (Option<Self>, &'static str) {
        if mode == HypervisorMode::Mock
            || (mode == HypervisorMode::Auto && !crate::hypervisor::libvirt::LibvirtHypervisor::installed())
        {
            return (None, "mock");
        }
        let url = std::env::var("VEXA_ALERT_WEBHOOK").unwrap_or_default();
        let key = std::env::var("VEXA_ALERT_SECRET").unwrap_or_default();
        if url.is_empty() && key.is_empty() {
            return (None, "off");
        }
        match validate_source_url(&url) {
            Ok(url) if url.query().is_none() && (32..=256).contains(&key.len()) => {
                (Some(Self { url, key }), "configured")
            }
            _ => (None, "invalid"),
        }
    }

    async fn send(&self, events: &[Transition]) -> Result<(), ()> {
        let targets = resolve_public_targets(&self.url).await.map_err(|_| ())?;
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8));
        if let Some(host) = self.url.domain() {
            builder = builder.resolve_to_addrs(host, &targets);
        }
        let client = builder.build().map_err(|_| ())?;
        let payload = serde_json::to_vec(&json!({
            "sent_at": Utc::now().timestamp(), "events": events,
        }))
        .map_err(|_| ())?;
        let mut signer = Hmac::<Sha256>::new_from_slice(self.key.as_bytes()).map_err(|_| ())?;
        signer.update(&payload);
        let signature = format!("sha256={:x}", signer.finalize().into_bytes());
        let response = client
            .post(self.url.clone())
            .header("Content-Type", "application/json")
            .header("X-Vexa-Signature", signature)
            .body(payload)
            .send()
            .await
            .map_err(|_| ())?;
        if response.status().is_success()
            && response.remote_addr().is_some_and(|peer| targets.contains(&peer))
        {
            Ok(())
        } else {
            Err(())
        }
    }
}

pub async fn worker(state: Arc<AppState>) {
    let (hook, status) = Webhook::configured(state.config.hypervisor_mode);
    if status == "invalid" {
        tracing::warn!("Alert webhook configuration is invalid. Only in-panel delivery is available.");
    }
    loop {
        let now = Utc::now().timestamp();
        match fresh_since(&state, now).and_then(|since| evaluate(&state.db, now, since)) {
            Ok(events) => {
                if let Some(hook) = hook.as_ref().filter(|_| !events.is_empty()) {
                    if hook.send(&events).await.is_err() {
                        tracing::warn!(
                            count = events.len(),
                            "Alert webhook delivery failed. Check local alert history."
                        );
                    }
                }
            }
            Err(error) => tracing::warn!(%error, "Alert evaluation failed"),
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin(db: &Database) -> AuthContext {
        let actor = db.bootstrap_admin("alert-admin", "unused").unwrap();
        AuthContext {
            actor_type: "admin",
            actor_id: actor.id.clone(),
            admin: Some(actor),
            permissions: vec!["*".into()],
            session_hash: Some([1; 32]),
            source_ip: None,
            user_agent: None,
            request_id: Some("alert-test".into()),
        }
    }

    fn sql(db: &Database, statement: &str) {
        db.with_connection(|db| Ok(db.execute_batch(statement)?)).unwrap();
    }

    fn count(db: &Database, statement: &str) -> i64 {
        db.with_connection(|db| Ok(db.query_row(statement, [], |row| row.get(0))?))
            .unwrap()
    }

    #[test]
    fn policy_requires_a_scoped_admin_session_explicit_fields_and_current_revision() {
        let db = Database::open_in_memory().unwrap();
        let auth = admin(&db);
        let mut policy = Policy::default();
        let mut candidate = serde_json::to_value(&policy).unwrap();
        candidate["webhook"] = json!("https://example.com");
        assert!(serde_json::from_value::<Policy>(candidate).is_err());
        assert!(serde_json::from_value::<Policy>(json!({"revision": 0, "host_cpu": 80})).is_err());
        assert!(serde_json::from_value::<Policy>(serde_json::to_value(&policy).unwrap()).is_ok());

        let mut denied = auth.clone();
        denied.admin = None;
        assert!(matches!(policy.save(&db, &denied, 1), Err(AppError::Forbidden)));
        let mut denied = auth.clone();
        denied.admin.as_mut().unwrap().role = AdminRole::ReadOnly;
        assert!(matches!(authorize(&denied), Err(AppError::Forbidden)));
        let mut denied = auth.clone();
        denied.session_hash = None;
        assert!(matches!(authorize(&denied), Err(AppError::Forbidden)));
        let mut read_only = auth.clone();
        read_only.permissions = vec!["settings:read".into(), "host:read".into(), "vms:read".into()];
        assert!(authorize(&read_only).is_ok());
        assert!(matches!(
            policy.save(&db, &read_only, 1),
            Err(AppError::Forbidden)
        ));

        for limit in [0, 101] {
            policy.host_cpu = Some(limit);
            assert!(matches!(policy.save(&db, &auth, 1), Err(AppError::Validation(_))));
        }
        policy.host_cpu = Some(100);
        policy.save(&db, &auth, 1).unwrap();
        assert!(matches!(policy.save(&db, &auth, 1), Err(AppError::Conflict(_))));
        assert_eq!(count(&db, "SELECT revision FROM alert_policy"), 1);
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM audit_log WHERE action = 'alerts.configure'"
            ),
            1
        );
    }

    #[test]
    fn repeated_or_stale_samples_do_not_reopen_or_clear_alerts() {
        let db = Database::open_in_memory().unwrap();
        let auth = admin(&db);
        sql(
            &db,
            "INSERT INTO host_metrics(sampled_at,cpu_percent,memory_total_bytes,memory_used_bytes)
                    VALUES (90,90,1000,900)",
        );
        assert!(evaluate(&db, 100, 40).unwrap().is_empty());
        let mut policy = Policy {
            host_cpu: Some(90),
            host_memory: Some(90),
            host_storage: Some(50),
            ..Default::default()
        };
        policy.save(&db, &auth, 100).unwrap();
        let opened = evaluate(&db, 100, 40).unwrap();
        assert_eq!(opened.len(), 2);
        assert!(opened.iter().all(|e| e.reason.is_none() && e.value == 90.0));
        assert!(evaluate(&db, 105, 45).unwrap().is_empty());
        assert!(evaluate(&db, 200, 140).unwrap().is_empty());
        sql(
            &db,
            "INSERT INTO host_metrics(sampled_at,cpu_percent) VALUES (201,10)",
        );
        let cleared = evaluate(&db, 201, 141).unwrap();
        assert_eq!(cleared.len(), 1);
        assert_eq!(cleared[0].metric, "host_cpu");
        assert_eq!(cleared[0].reason, Some("recovered"));
        assert_eq!(cleared[0].value, 10.0);
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM threshold_alerts WHERE closed_at IS NULL"
            ),
            1
        );
        policy.revision = 1;
        policy.host_memory = None;
        policy.save(&db, &auth, 202).unwrap();
        assert_eq!(evaluate(&db, 203, 143).unwrap()[0].reason, Some("disabled"));
        evaluate(&db, 31 * 86400, 31 * 86400 - 60).unwrap();
        assert_eq!(count(&db, "SELECT COUNT(*) FROM threshold_alerts"), 0);
    }

    #[test]
    fn vm_alerts_ignore_unlimited_traffic_and_keep_counters_intact() {
        let db = Database::open_in_memory().unwrap();
        let auth = admin(&db);
        Policy {
            vm_cpu: Some(80),
            vm_traffic: Some(90),
            ..Default::default()
        }
        .save(&db, &auth, 90)
        .unwrap();
        sql(
            &db,
            "INSERT INTO vms(id,name,hostname,state,vcpus,memory_mib,disk_gib,created_at,updated_at,
                 traffic_used_bytes,traffic_limit_bytes) VALUES
                 ('a','alpha','alpha','running',1,1024,10,90,90,995,1000),
                 ('b','beta','beta','stopped',1,1024,10,90,90,995,0),
                 ('c','gamma','gamma','running',1,1024,10,90,90,995,NULL);
                 INSERT INTO vm_metrics(vm_id,sampled_at,cpu_percent)
                 VALUES ('a',90,10), ('a',95,100), ('b',95,99), ('c',95,10);",
        );
        let episodes = evaluate(&db, 100, 40).unwrap();
        assert_eq!(episodes.len(), 2);
        assert!(episodes.iter().all(|e| e.vm_id.as_deref() == Some("a")));
        assert!(evaluate(&db, 110, 50).unwrap().is_empty());
        assert_eq!(count(&db, "SELECT sum(traffic_used_bytes) FROM vms"), 2985);
        assert_eq!(
            count(&db, "SELECT count(*) FROM vms WHERE traffic_limit_bytes IS NULL"),
            1
        );
        assert_eq!(
            count(&db, "SELECT count(*) FROM vms WHERE traffic_limit_bytes = 0"),
            1
        );
        sql(&db, "UPDATE vms SET traffic_limit_bytes=NULL WHERE id='a';");
        assert_eq!(evaluate(&db, 120, 60).unwrap()[0].reason, Some("unlimited"));
        sql(&db, "DELETE FROM vms WHERE id='a';");
        assert_eq!(evaluate(&db, 130, 70).unwrap()[0].reason, Some("removed"));
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM threshold_alerts WHERE closed_at IS NULL"
            ),
            0
        );
    }

    #[tokio::test]
    async fn mock_and_private_webhooks_are_never_contacted() {
        assert!(Webhook::configured(HypervisorMode::Mock).0.is_none());
        for target in ["https://127.0.0.1/", "https://169.254.169.254/", "https://[::1]/"] {
            let hook = Webhook {
                url: validate_source_url(target).unwrap(),
                key: "k".repeat(32),
            };
            assert!(hook.send(&[]).await.is_err());
        }
    }
}
