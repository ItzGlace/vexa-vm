use super::*;
use axum::{
    http::header,
    response::{IntoResponse, Response},
};
use rusqlite::TransactionBehavior;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveTemplate {
    name: String,
    plan: Plan,
}

pub async fn templates(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> AppResult<Json<Value>> {
    authorize(&auth)?;
    let list = state.db.with_connection(|db| {
        let mut query = db.prepare(
            "SELECT id, name, platform FROM provisioning_templates WHERE admin_id=?1 ORDER BY name",
        )?;
        let rows = query.query_map([&auth.actor_id], |row| {
            Ok(json!({
                "id": row.get::<_, String>(0)?,
                "name": row.get::<_, String>(1)?,
                "platform": row.get::<_, String>(2)?,
            }))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    })?;
    Ok(Json(json!({ "templates": list })))
}

pub async fn save_template(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(input): Json<SaveTemplate>,
) -> AppResult<Json<Value>> {
    authorize(&auth)?;
    input.plan.validate()?;
    let name = input.name.trim();
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b' ' | b'-' | b'_' | b'.'))
    {
        return Err(invalid(
            "use a template name of 1–64 letters, digits, spaces, periods, underscores or hyphens",
        ));
    }
    let id = Uuid::new_v4().to_string();
    let context = format!("admin:{}:template:{id}", auth.actor_id);
    let envelope = input.plan.encrypt(&state.security, &context)?;
    state.db.with_transaction(TransactionBehavior::Immediate, |db| {
        let count: i64 = db.query_row(
            "SELECT count(*) FROM provisioning_templates WHERE admin_id=?1",
            [&auth.actor_id],
            |row| row.get(0),
        )?;
        if count >= 50 {
            return Err(AppError::Conflict(
                "each administrator may save 50 templates".into(),
            ));
        }
        if db.execute(
            "INSERT INTO provisioning_templates(id, admin_id, name, platform, envelope)
             VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (admin_id, name) DO NOTHING",
            params![id, auth.actor_id, name, input.plan.platform, envelope],
        )? == 0
        {
            return Err(AppError::Conflict("this template name is already in use".into()));
        }
        Ok(())
    })?;
    audit(
        &state,
        &auth,
        "provisioning.template.create",
        "provisioning_template",
        &id,
        true,
    )?;
    Ok(Json(json!({"id": id})))
}

pub async fn load_template(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> AppResult<Response> {
    authorize(&auth)?;
    let id = id.to_string();
    let (name, envelope) = state.db.with_connection(|db| {
        db.query_row(
            "SELECT name, envelope FROM provisioning_templates WHERE id=?1 AND admin_id=?2",
            params![id, auth.actor_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("template".into()))
    })?;
    let context = format!("admin:{}:template:{id}", auth.actor_id);
    let plan = Plan::decrypt(&state.security, &envelope, &context)?;
    audit(
        &state,
        &auth,
        "provisioning.template.read",
        "provisioning_template",
        &id,
        true,
    )?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"name": name, "plan": plan})),
    )
        .into_response())
}

pub async fn delete_template(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    authorize(&auth)?;
    let id = id.to_string();
    state.db.with_connection(|db| {
        if db.execute(
            "DELETE FROM provisioning_templates WHERE id=?1 AND admin_id=?2",
            params![id, auth.actor_id],
        )? == 0
        {
            return Err(AppError::NotFound("template".into()));
        }
        Ok(())
    })?;
    audit(
        &state,
        &auth,
        "provisioning.template.delete",
        "provisioning_template",
        &id,
        true,
    )?;
    Ok(Json(json!({"deleted":true})))
}
