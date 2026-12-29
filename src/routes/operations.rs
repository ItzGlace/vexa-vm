//! Operator annotations are independent of guest metadata, customer links and VM lifecycle.
//! The node maintenance switch pauses new requests and never cancels work already accepted.
use super::auth::AuthContext;
use crate::{
    db::{require_node_open, Database},
    error::{AppError, AppResult},
    hypervisor::PowerAction,
    security::Security,
    state::AppState,
};
use axum::{
    extract::{Path, State},
    http::header,
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};

pub(crate) fn require_open(db: &Database) -> AppResult<()> {
    db.with_connection(require_node_open)
}

pub(crate) fn require_power(db: &Database, action: PowerAction) -> AppResult<()> {
    match action {
        PowerAction::Shutdown | PowerAction::ForceOff | PowerAction::Suspend => Ok(()),
        PowerAction::Start | PowerAction::Resume | PowerAction::Reboot | PowerAction::Reset => {
            require_open(db)
        }
    }
}

fn response(body: Value) -> Response {
    ([(header::CACHE_CONTROL, "private, no-store")], Json(body)).into_response()
}

// Record the actor and impact in the same transaction as the edit. Free-form text
// and individual tags are purposely excluded from the immutable audit stream.
fn audit(
    conn: &Connection,
    auth: &AuthContext,
    action: &str,
    vm_id: Option<&str>,
    details: Value,
) -> AppResult<()> {
    conn.execute(
        "INSERT INTO audit_log(occurred_at, actor_type, actor_id, action, resource_type, resource_id,
            request_id, source_ip, user_agent, success, details_json)
         VALUES (unixepoch(), ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)",
        params![
            auth.actor_type,
            auth.actor_id,
            action,
            if vm_id.is_some() { "vm" } else { "host" },
            vm_id,
            auth.request_id,
            auth.source_ip,
            auth.user_agent,
            details.to_string(),
        ],
    )?;
    Ok(())
}

fn stale() -> AppError {
    AppError::Conflict("The record changed. Reload and review it before saving again.".into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceChange {
    enabled: bool,
    reason: String,
    revision: i64,
}

fn maintenance(conn: &Connection, auth: &AuthContext) -> AppResult<Value> {
    let (enabled, reason, revision, updated_at) = conn
        .query_row(
            "SELECT enabled, reason, revision, updated_at FROM node_maintenance WHERE singleton = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, bool>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            },
        )
        .optional()?
        .unwrap_or_default();
    Ok(json!({
        "enabled": enabled, "reason": reason, "revision": revision, "updated_at": updated_at,
        "can_edit": auth.allows("settings:write") && auth.allows("settings:read"),
    }))
}

pub async fn get_maintenance(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> AppResult<Response> {
    if !auth.allows("host:read") {
        auth.require("settings:read")?;
    }
    state
        .db
        .with_connection(|conn| maintenance(conn, &auth))
        .map(response)
}

fn save_maintenance(db: &Database, auth: &AuthContext, change: MaintenanceChange) -> AppResult<Value> {
    auth.require("settings:read")?;
    auth.require("settings:write")?;
    let reason = change.reason.trim();
    if (change.enabled && reason.is_empty())
        || reason.chars().count() > 240
        || reason.chars().any(char::is_control)
    {
        return Err(AppError::Validation(
            "Enter a single-line maintenance reason of up to 240 characters.".into(),
        ));
    }
    db.with_transaction(TransactionBehavior::Immediate, |tx| {
        let current = maintenance(tx, auth)?;
        if current["revision"].as_i64() != Some(change.revision) {
            return Err(stale());
        }
        tx.execute(
            "INSERT INTO node_maintenance(singleton, enabled, reason, revision, updated_at)
             VALUES(1, ?1, ?2, 1, ?3)
             ON CONFLICT(singleton) DO UPDATE SET enabled = excluded.enabled,
               reason = excluded.reason, revision = revision + 1, updated_at = excluded.updated_at",
            params![
                change.enabled,
                if change.enabled { reason } else { "" },
                Utc::now().timestamp()
            ],
        )?;
        audit(
            tx,
            auth,
            "host.maintenance",
            None,
            json!({"enabled":change.enabled}),
        )?;
        maintenance(tx, auth)
    })
}

pub async fn set_maintenance(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(change): Json<MaintenanceChange>,
) -> AppResult<Response> {
    save_maintenance(&state.db, &auth, change).map(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnnotationChange {
    vm_id: String,
    tags: Vec<String>,
    notes: String,
    revision: i64,
}

fn normalize_tags(tags: &[String]) -> AppResult<Vec<String>> {
    if tags.len() > 16 {
        return Err(AppError::Validation("Use up to 16 tags per VM.".into()));
    }
    let mut result = Vec::new();
    for tag in tags {
        let value = tag.trim().to_ascii_lowercase();
        if value.is_empty()
            || value.len() > 32
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
        {
            return Err(AppError::Validation(
                "Tags need 1–32 letters (A–Z), digits, periods, underscores, colons or hyphens.".into(),
            ));
        }
        if !result.contains(&value) {
            result.push(value);
        }
    }
    Ok(result)
}

fn decode_tags(encoded: &str) -> AppResult<Vec<String>> {
    serde_json::from_str(encoded).map_err(|_| AppError::Internal("Invalid stored VM tags".into()))
}

fn annotations(db: &Database, security: &Security, auth: &AuthContext, vm_id: &str) -> AppResult<Value> {
    auth.require("vms:read")?;
    let row = db.with_connection(|conn| {
        conn.query_row(
            "SELECT tags_json, note_envelope, revision, updated_at FROM vm_annotations WHERE vm_id = ?1",
            [vm_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(Into::into)
    })?;
    let (tags, notes, revision, updated_at) = if let Some((tags, encrypted, revision, updated_at)) = row {
        (
            decode_tags(&tags)?,
            security.decrypt_secret(&encrypted, &format!("vm:{vm_id}:notes"))?,
            revision,
            Some(updated_at),
        )
    } else {
        (Vec::new(), String::new(), 0, None)
    };
    Ok(json!({
        "vm_id": vm_id, "tags": tags, "notes": notes, "revision": revision, "updated_at": updated_at,
        "can_edit": auth.allows("vms:edit"),
    }))
}

fn resolve_vm(db: &Database, id: &str) -> AppResult<String> {
    db.get_vm(id)?
        .map(|vm| vm.id)
        .ok_or_else(|| AppError::NotFound("VM".into()))
}

pub async fn get_annotations(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> AppResult<Response> {
    auth.require("vms:read")?;
    let vm_id = resolve_vm(&state.db, &id)?;
    annotations(&state.db, &state.security, &auth, &vm_id).map(response)
}

fn save_annotations(
    db: &Database,
    security: &Security,
    auth: &AuthContext,
    id: &str,
    change: AnnotationChange,
) -> AppResult<Value> {
    auth.require("vms:read")?;
    auth.require("vms:edit")?;
    let vm_id = resolve_vm(db, id)?;
    // A VM name in the URL could have been reused since this form loaded.
    if change.vm_id != vm_id {
        return Err(stale());
    }
    let tags = normalize_tags(&change.tags)?;
    if change.notes.chars().count() > 4096
        || change
            .notes
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(AppError::Validation(
            "Use up to 4,096 plain-text characters for notes.".into(),
        ));
    }
    let encrypted = security.encrypt_secret(&change.notes, &format!("vm:{vm_id}:notes"))?;
    let updated_at = Utc::now().timestamp();
    db.with_transaction(TransactionBehavior::Immediate, |tx| {
        let revision = tx
            .query_row(
                "SELECT revision FROM vm_annotations WHERE vm_id = ?1",
                [&vm_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0);
        if revision != change.revision {
            return Err(stale());
        }
        tx.execute(
            "INSERT INTO vm_annotations(vm_id, tags_json, note_envelope, revision, updated_at)
             VALUES(?1, ?2, ?3, 1, ?4)
             ON CONFLICT(vm_id) DO UPDATE SET tags_json = excluded.tags_json,
                 note_envelope = excluded.note_envelope, revision = revision + 1,
                 updated_at = excluded.updated_at",
            params![vm_id, json!(tags).to_string(), encrypted, updated_at],
        )?;
        audit(
            tx,
            auth,
            "vm.annotations",
            Some(&vm_id),
            json!({
                "tag_count": tags.len(), "has_notes": !change.notes.is_empty(), "revision": revision + 1,
            }),
        )?;
        Ok(json!({
            "vm_id":vm_id, "tags":tags, "notes":change.notes, "revision":revision + 1,
            "can_edit":true, "updated_at":updated_at,
        }))
    })
}

pub async fn set_annotations(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(change): Json<AnnotationChange>,
) -> AppResult<Response> {
    save_annotations(&state.db, &state.security, &auth, &id, change).map(response)
}

pub async fn list_tags(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> AppResult<Response> {
    auth.require("vms:read")?;
    let tags = state.db.with_connection(|conn| {
        let mut stmt = conn.prepare("SELECT vm_id, tags_json FROM vm_annotations WHERE tags_json <> '[]'")?;
        let mut rows = stmt.query([])?;
        let mut tags = BTreeMap::<String, Vec<String>>::new();
        while let Some(row) = rows.next()? {
            tags.insert(row.get(0)?, decode_tags(&row.get::<_, String>(1)?)?);
        }
        Ok(tags)
    })?;
    Ok(response(json!({ "tags":tags })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{NewJob, NewVm};

    fn auth(permissions: &[&str]) -> AuthContext {
        AuthContext {
            actor_type: "api_key",
            actor_id: "test-key".into(),
            admin: None,
            permissions: permissions.iter().map(|value| value.to_string()).collect(),
            session_hash: None,
            source_ip: None,
            user_agent: None,
            request_id: None,
        }
    }

    fn test_vm(db: &Database) -> String {
        let spec: NewVm = serde_json::from_value(json!({
            "name":"alpha", "hostname":"alpha.example.test", "vcpus":1, "memory_mib":1024,
            "disk_gib":20,"firmware":"bios","metadata":{"preserved":true}
        }))
        .unwrap();
        db.create_vm(&spec).unwrap().id
    }

    #[test]
    fn notes_are_encrypted_scoped_and_protected_against_stale_writes() {
        let db = Database::open_in_memory().unwrap();
        let security = Security::new([3; 32]);
        let id = test_vm(&db);
        let edit = auth(&["vms:read", "vms:edit"]);
        let change = || AnnotationChange {
            vm_id: id.clone(),
            tags: vec!["Web".into(), "web".into()],
            notes: "restricted text".into(),
            revision: 0,
        };
        assert!(matches!(
            save_annotations(&db, &security, &auth(&["vms:read"]), &id, change()),
            Err(AppError::Forbidden)
        ));
        let mut wrong = change();
        wrong.vm_id = "other".into();
        assert!(matches!(
            save_annotations(&db, &security, &edit, "alpha", wrong),
            Err(AppError::Conflict(_))
        ));
        let saved = save_annotations(&db, &security, &edit, &id, change()).unwrap();
        assert_eq!(saved["revision"], 1);
        assert_eq!(saved["tags"], json!(["web"]));
        assert!(matches!(
            save_annotations(&db, &security, &edit, &id, change()),
            Err(AppError::Conflict(_))
        ));
        assert_eq!(
            annotations(&db, &security, &edit, &id).unwrap()["notes"],
            "restricted text"
        );
        assert_eq!(
            db.get_vm(&id).unwrap().unwrap().metadata,
            json!({"preserved":true})
        );
        db.with_connection(|conn| {
            let stored: String =
                conn.query_row("SELECT note_envelope FROM vm_annotations", [], |r| r.get(0))?;
            let details: String = conn.query_row(
                "SELECT details_json FROM audit_log WHERE action='vm.annotations'",
                [],
                |r| r.get(0),
            )?;
            assert!(!stored.contains("restricted text"));
            assert!(!details.contains("restricted text") && !details.contains("web"));
            Ok(())
        })
        .unwrap();
        db.delete_vm(&id).unwrap();
        assert_eq!(annotations(&db, &security, &edit, &id).unwrap()["revision"], 0);
    }

    #[test]
    fn tags_and_reasons_are_validated_before_save() {
        assert!(normalize_tags(&["<img>".into()]).is_err());
        assert!(normalize_tags(&vec!["tag".into(); 17]).is_err());
        assert!(normalize_tags(&["a".repeat(33)]).is_err());
        let db = Database::open_in_memory().unwrap();
        let invalid = MaintenanceChange {
            enabled: true,
            reason: "\n ".into(),
            revision: 0,
        };
        assert!(matches!(
            save_maintenance(&db, &auth(&["*"]), invalid),
            Err(AppError::Validation(_))
        ));
        require_open(&db).unwrap();
    }

    #[test]
    fn maintenance_rechecks_job_admission_and_preserves_already_accepted_jobs() {
        let db = Database::open_in_memory().unwrap();
        let id = test_vm(&db);
        let job = |kind: &str, action: PowerAction| NewJob {
            kind: kind.into(),
            vm_id: Some(id.clone()),
            payload: json!({"action":action}),
            idempotency_key: None,
            run_after: None,
            max_attempts: 1,
            actor_type: None,
            actor_id: None,
        };
        let change = |enabled, revision| MaintenanceChange {
            enabled,
            reason: "Storage service".into(),
            revision,
        };
        let editor = auth(&["settings:read", "settings:write"]);
        assert!(matches!(
            save_maintenance(&db, &auth(&["settings:read"]), change(true, 0)),
            Err(AppError::Forbidden)
        ));
        let mut existing = job("vm.power", PowerAction::Start);
        existing.idempotency_key = Some("accepted".into());
        let old_id = db.enqueue_job(&existing).unwrap().id;
        save_maintenance(&db, &editor, change(true, 0)).unwrap();
        assert_eq!(db.enqueue_job(&existing).unwrap().id, old_id);
        assert!(matches!(
            save_maintenance(&db, &editor, change(false, 0)),
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            db.enqueue_job(&job("vm.create", PowerAction::Start)),
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            db.enqueue_reinstall_job(
                &job("vm.reinstall", PowerAction::Start),
                None,
                crate::models::VmState::Running
            ),
            Err(AppError::Conflict(_))
        ));
        for action in [
            PowerAction::Start,
            PowerAction::Resume,
            PowerAction::Reboot,
            PowerAction::Reset,
        ] {
            assert!(require_power(&db, action).is_err());
            assert!(matches!(
                db.enqueue_job(&job("vm.power", action)),
                Err(AppError::Conflict(_))
            ));
        }
        for action in [PowerAction::Shutdown, PowerAction::ForceOff, PowerAction::Suspend] {
            require_power(&db, action).unwrap();
            db.enqueue_job(&job("vm.power", action)).unwrap();
        }
        let end = save_maintenance(&db, &editor, change(false, 1)).unwrap();
        assert_eq!(end["reason"], "");
        require_open(&db).unwrap();
        db.enqueue_job(&job("vm.power", PowerAction::Start)).unwrap();
    }
}
