//! Application manifests and explicitly authorized guest installations.
use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde_json::{json, Value};

use super::auth::AuthContext;
use crate::{
    config::HypervisorMode,
    error::{AppError, AppResult},
    hypervisor::{libvirt::LibvirtHypervisor, CreateVmRequest, VmImage},
    models::{AdminRole, Vm},
    services::{
        catalog::manifests,
        installations::{self, InstallRequest},
    },
    state::AppState,
};

pub fn authorize(auth: &AuthContext) -> AppResult<()> {
    // A wildcard API key is not an interactive administrator's approval.
    if auth.actor_type != "admin"
        || auth.session_hash.is_none()
        || !matches!(
            auth.admin.as_ref().map(|a| a.role),
            Some(AdminRole::Admin | AdminRole::SuperAdmin)
        )
    {
        return Err(AppError::Forbidden);
    }
    auth.require("vms:read")?;
    auth.require("vms:reinstall")?;
    auth.require("vms:edit")
}

fn availability(state: &AppState, auth: &AuthContext) -> AppResult<()> {
    authorize(auth)?;
    super::operations::require_open(&state.db)?;
    let enabled = match state.config.hypervisor_mode {
        HypervisorMode::Auto => LibvirtHypervisor::installed(),
        HypervisorMode::Libvirt => true,
        HypervisorMode::Mock => false,
    };
    if !enabled {
        return Err(AppError::Conflict(
            "installation requires a libvirt guest with QEMU Guest Agent".into(),
        ));
    }
    Ok(())
}

fn response(code: StatusCode, value: Value) -> Response {
    (code, [(header::CACHE_CONTROL, "private, no-store")], Json(value)).into_response()
}

pub async fn catalog(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> AppResult<Response> {
    auth.require("vms:read")?;
    let reason = availability(&state, &auth).err().map(|e| e.to_string());
    Ok(response(
        StatusCode::OK,
        json!({
            "items":manifests(), "can_install":reason.is_none(), "reason":reason,
        }),
    ))
}

fn guest(state: &AppState, id: &str) -> AppResult<Vm> {
    state
        .db
        .get_vm(id)?
        .ok_or_else(|| AppError::NotFound("VM".into()))
}

async fn detect(state: &AppState, vm: &Vm) -> AppResult<String> {
    let uuid = installations::domain(vm)
        .ok_or_else(|| AppError::Conflict("start the VM and wait for domain discovery".into()))?;
    installations::guest_os(state, &uuid).await.ok_or_else(|| {
        AppError::Conflict("enable QEMU Guest Agent and guest-get-osinfo inside the VM".into())
    })
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> AppResult<Response> {
    auth.require("vms:read")?;
    let vm = guest(&state, &id)?;
    let items = installations::history(&state.db, &vm.id)?;
    let active = items
        .iter()
        .any(|item| matches!(item.status.as_str(), "queued" | "running"));
    let result = match availability(&state, &auth) {
        Err(error) => Err(error),
        Ok(()) if active => Err(AppError::Conflict("an installation is in progress".into())),
        Ok(()) => detect(&state, &vm).await,
    };
    let (os_id, reason) = match result {
        Ok(id) => (Some(id), None),
        Err(error) => (None, Some(error.to_string())),
    };
    Ok(response(
        StatusCode::OK,
        json!({
            "items":items, "can_install":reason.is_none(), "reason":reason, "os_id":os_id,
        }),
    ))
}

pub async fn install(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(request): Json<InstallRequest>,
) -> AppResult<Response> {
    availability(&state, &auth)?;
    installations::approved(&request)?;
    let vm = guest(&state, &id)?;
    let _guard = installations::admission_guard(&state, &vm.id).await?;
    let os = detect(&state, &vm).await?;
    let item = installations::enqueue(&state.db, &auth, &vm, &request, false, Some(&os))?;
    Ok(response(StatusCode::ACCEPTED, json!({"installation":item})))
}

/// Called inside the provisional VM publication path. A cancelled publication
/// deletes the provisional row, cascading to the never-dispatched installation.
pub fn queue_creation(
    state: &AppState,
    auth: &AuthContext,
    vm: &Vm,
    request: &CreateVmRequest,
    installation: &InstallRequest,
) -> AppResult<()> {
    availability(state, auth)?;
    if installation.retry_of.is_some()
        || !request.start
        || !request.hardware.guest_agent
        || !matches!(request.image, VmImage::Qcow2 { .. } | VmImage::Raw { .. })
        || !matches!(
            vm.os_family.to_ascii_lowercase().as_str(),
            "linux" | "debian" | "ubuntu"
        )
    {
        return Err(AppError::Validation(
            "choose an automatic Linux cloud image, enable the QEMU agent channel and start after creation"
                .into(),
        ));
    }
    let image = vm
        .iso_id
        .as_deref()
        .map(|id| state.db.get_iso(id))
        .transpose()?
        .flatten()
        .ok_or_else(|| AppError::Validation("select a cloud-init image".into()))?;
    if !image.supports_cloud_init {
        return Err(AppError::Validation(
            "application installation requires a cloud-init image".into(),
        ));
    }
    installations::enqueue(&state.db, auth, vm, installation, true, None)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_bearer_key_cannot_dispatch_installations() {
        let key = AuthContext {
            actor_type: "api_key",
            actor_id: "automation".into(),
            admin: None,
            permissions: vec!["*".into()],
            session_hash: None,
            source_ip: None,
            user_agent: None,
            request_id: None,
        };
        assert!(matches!(authorize(&key), Err(AppError::Forbidden)));
    }
}
