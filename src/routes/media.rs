//! Authorized optical media edits and synchronized libvirt autostart.
use super::{api, auth::AuthContext};
use crate::{
    error::{AppError, AppResult},
    hypervisor::{
        media::{check_identity, valid_target, Change},
        VmPowerState,
    },
    models::{InstallMode, IsoImage, NewAuditEvent, Vm, VmPatch, VmState},
    state::AppState,
};
use axum::{
    extract::{Path, State},
    Extension, Json,
};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::{
    path::{Path as FsPath, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

fn domain(vm: &Vm) -> AppResult<Uuid> {
    vm.libvirt_uuid
        .as_deref()
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(|| AppError::Conflict("refresh domain inventory before editing this VM".into()))
}

fn busy(state: &AppState, vm: &Vm) -> AppResult<bool> {
    if matches!(
        vm.state,
        VmState::Creating | VmState::Reinstalling | VmState::Migrating
    ) {
        return Ok(true);
    }
    state.db.with_connection(|conn| {
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM jobs WHERE vm_id = ?1 AND status IN ('queued','running'))",
            [&vm.id],
            |row| row.get(0),
        )?)
    })
}

fn record(
    state: &AppState,
    auth: &AuthContext,
    vm: &Vm,
    action: &str,
    success: bool,
    details: Value,
) -> AppResult<()> {
    state.db.append_audit(&NewAuditEvent {
        actor_type: auth.actor_type.into(),
        actor_id: Some(auth.actor_id.clone()),
        action: action.into(),
        resource_type: "vm".into(),
        resource_id: Some(vm.id.clone()),
        request_id: auth.request_id.clone(),
        source_ip: auth.source_ip.clone(),
        user_agent: auth.user_agent.clone(),
        success,
        details,
    })?;
    Ok(())
}

fn library_path(state: &AppState, image: &IsoImage) -> Option<PathBuf> {
    let path = image.local_path.as_deref()?;
    let installer = image.install_mode == InstallMode::Manual
        || image
            .metadata
            .get("unattended_installer")
            .and_then(Value::as_bool)
            == Some(true);
    if !installer || !api::iso_is_ready(image) {
        return None;
    }
    let path = FsPath::new(path).canonicalize().ok()?;
    api::validate_local_image_path(state, path.to_str()?).ok()?;
    if !path.extension()?.to_str()?.eq_ignore_ascii_case("iso")
        || path.starts_with(state.config.cloud_init_storage.canonicalize().ok()?)
        || path.to_str()?.chars().any(char::is_control)
    {
        return None;
    }
    Some(path)
}

fn guest(state: &AppState, id: &str) -> AppResult<Vm> {
    state
        .db
        .get_vm(id)?
        .ok_or_else(|| AppError::NotFound("VM".into()))
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.require("vms:read")?;
    let vm = guest(&state, &id)?;
    let info = state.hypervisor.get_vm(&vm.name).await?;
    check_identity(&info, domain(&vm)?)?;
    let stopped = info.state == VmPowerState::ShutOff;
    let busy = busy(&state, &vm)?;
    let mut images = Vec::new();
    let mut paths = std::collections::HashMap::new();
    if auth.allows("isos:read") {
        for image in state.db.list_isos(false)? {
            if let Some(path) = library_path(&state, &image) {
                images.push(json!({"id":image.id,"name":image.name}));
                paths.insert(path, image.id);
            }
        }
    }
    let drives = state
        .hypervisor
        .optical_drives(&vm.name)
        .await?
        .into_iter()
        .map(|drive| {
            let image_id = drive.source.as_ref().and_then(|path| paths.get(path));
            json!({"target":drive.target,"image_id":image_id,"present":drive.present,
                "protected":drive.source.is_some() && image_id.is_none()})
        })
        .collect::<Vec<_>>();
    let can_autostart = auth.allows("vms:edit") && auth.allows("vms:power") && !busy
        && (info.autostart || crate::hypervisor::nics::private_bindings(&state.db, &vm.id)?.is_empty());
    Ok(Json(json!({"name":vm.name,"drives":drives,"images":images,
        "autostart":info.autostart,"can_autostart":can_autostart,
        "stopped":stopped,"busy":busy,
        "can_change":stopped && !busy && auth.allows("vms:reinstall") && auth.allows("isos:read")
    })))
}

// Missing fields must not silently turn a malformed mount into an eject.
fn nullable_id<'de, D: Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(de)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    target: String,
    #[serde(deserialize_with = "nullable_id")]
    image_id: Option<String>,
    #[serde(deserialize_with = "nullable_id")]
    expected_image_id: Option<String>,
    confirmation: String,
}

fn check_file(path: &FsPath, size: Option<u64>, sha256: &str) -> AppResult<()> {
    let (bytes, actual) = api::verify_local_image(path)?;
    if bytes == 0 || size.is_some_and(|expected| bytes != expected) || !sha256.eq_ignore_ascii_case(&actual) {
        return Err(AppError::Conflict(
            "the selected ISO changed; verify it in the library".into(),
        ));
    }
    Ok(())
}

pub async fn change(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(input): Json<Request>,
) -> AppResult<Json<Value>> {
    auth.require("vms:read")?;
    auth.require("vms:reinstall")?;
    auth.require("isos:read")?;
    let vm = guest(&state, &id)?;
    if input.confirmation != vm.name || !valid_target(&input.target) {
        return Err(AppError::Validation(
            "verify the VM name and optical drive".into(),
        ));
    }
    let uuid = domain(&vm)?;
    if busy(&state, &vm)? || state.hypervisor.get_vm(&vm.name).await?.state != VmPowerState::ShutOff {
        return Err(AppError::Conflict(
            "wait for VM jobs to finish and shut down the guest".into(),
        ));
    }
    let mut guards = Vec::new();
    let mut resolve = |id: &str| -> AppResult<(IsoImage, PathBuf)> {
        let (guard, image) = api::acquire_iso_operation(&state, id)?;
        let path = library_path(&state, &image)
            .filter(|_| image.id == id)
            .ok_or_else(|| {
                AppError::Conflict("use a verified installer or driver ISO from the library".into())
            })?;
        guards.push(guard);
        Ok((image, path))
    };
    let expected = input
        .expected_image_id
        .as_deref()
        .map(&mut resolve)
        .transpose()?
        .map(|item| item.1);
    let source = if let Some(id) = input.image_id.as_deref() {
        let (image, path) = resolve(id)?;
        let owned = path.clone();
        tokio::task::spawn_blocking(move || {
            check_file(
                &owned,
                image.size_bytes,
                image.checksum_sha256.as_deref().unwrap_or_default(),
            )
        })
        .await
        .map_err(|_| AppError::Internal("ISO verification task failed".into()))??;
        Some(path)
    } else {
        None
    };
    if busy(&state, &guest(&state, &vm.id)?)? {
        return Err(AppError::Conflict("another VM operation is pending".into()));
    }
    let details =
        json!({"target":input.target,"image_id":input.image_id,"expected_image_id":input.expected_image_id});
    let operation = Change {
        uuid,
        target: input.target,
        expected,
        source,
    };
    record(&state, &auth, &vm, "vm.media.request", true, details.clone())?;
    // Client cancellation must not interrupt the libvirt mutation or its audit trail.
    tokio::spawn(async move {
        let _guards = guards;
        let result = state.hypervisor.change_media(&vm.name, operation).await;
        record(
            &state,
            &auth,
            &vm,
            "vm.media.complete",
            result.is_ok(),
            details.clone(),
        )?;
        result?;
        Ok(Json(
            json!({"applied":true,"target":details["target"],"image_id":details["image_id"]}),
        ))
    })
    .await
    .map_err(|_| AppError::Internal("media task failed; refresh drive inventory".into()))?
}

// Serialize the hypervisor write and the short SQLite update to prevent
// concurrent PATCH requests from interleaving the two halves.
static AUTOSTART: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(super) async fn patch_vm(
    state: &AppState,
    auth: &AuthContext,
    vm: &Vm,
    patch: &VmPatch,
) -> AppResult<Vm> {
    let Some(enabled) = patch.autostart else {
        return state.db.patch_vm(&vm.id, patch);
    };
    auth.require("vms:edit")?;
    if !auth.allows("vms:power") {
        if enabled != vm.autostart {
            return Err(AppError::Forbidden);
        }
        // Old forms may echo the stored value. Strip it even when it matches:
        // a concurrent edit or out-of-band libvirt change must survive.
        let mut other_edits = patch.clone();
        other_edits.autostart = None;
        return state.db.patch_vm(&vm.id, &other_edits);
    }
    let _guard = AUTOSTART.lock().await;
    let uuid = domain(vm)?;
    if busy(state, vm)? {
        return Err(AppError::Conflict(
            "wait for pending VM operations before editing startup".into(),
        ));
    }
    let details = json!({"autostart": enabled});
    record(state, auth, vm, "vm.autostart.request", true, details.clone())?;
    let previous = state.hypervisor.set_autostart(&vm.name, uuid, enabled).await;
    let result = match previous {
        Err(error) => Err(error.into()),
        Ok(previous) => {
            let saved = state.db.patch_vm(&vm.id, patch);
            if saved.is_err()
                && previous != enabled
                && state
                    .hypervisor
                    .set_autostart(&vm.name, uuid, previous)
                    .await
                    .is_err()
            {
                Err(AppError::Conflict(
                    "failed to restore autostart; review the domain before retrying".into(),
                ))
            } else {
                saved
            }
        }
    };
    record(state, auth, vm, "vm.autostart.complete", result.is_ok(), details)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_requests_never_eject() {
        assert!(serde_json::from_value::<Request>(json!({
            "target":"sde","expected_image_id":"current","confirmation":"demo"
        }))
        .is_err());
        assert!(serde_json::from_value::<Request>(json!({
            "target":"sde","image_id":null,"confirmation":"demo"
        }))
        .is_err());
    }

    #[test]
    fn substituted_iso_of_same_size_fails() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("driver.iso");
        std::fs::write(&file, b"verified").unwrap();
        let (size, sha) = api::verify_local_image(&file).unwrap();
        check_file(&file, Some(size), &sha).unwrap();
        std::fs::write(&file, b"modified").unwrap();
        assert!(check_file(&file, Some(size), &sha).is_err());
    }
}
