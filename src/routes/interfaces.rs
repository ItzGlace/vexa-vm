use super::auth::AuthContext;
use crate::{
    error::{AppError, AppResult},
    hypervisor::{
        nics::{self, InterfaceOptions, InterfaceReport},
        CreateVmRequest,
    },
    state::AppState,
};
use axum::{
    extract::{Path, State},
    Extension, Json,
};
use rusqlite::{params, TransactionBehavior};
use serde_json::Value;
use std::sync::Arc;

/// Generic metadata changes must never supply a routed TAP plan or drop a
/// host-owned binding. Accept an unmodified echo from older whole-form clients.
pub fn protect_metadata(current: Option<&Value>, request: &mut Value) -> AppResult<()> {
    let fields = [
        "routed_network",
        "imported_from_libvirt",
        "imported_at",
        "libvirt_uuid",
        "disk_path",
        "password_available",
    ];
    let patch_only = ["maintenance", "disk_protection", "ssh_keys"];
    for key in fields
        .into_iter()
        .chain(patch_only.into_iter().filter(|_| current.is_some()))
    {
        let existing = current.and_then(|v| v.get(key));
        if request.get(key).is_some() && request.get(key) != existing {
            return Err(AppError::Validation(format!(
                "VM metadata.{key} is managed by the server"
            )));
        }
        if let Some(value) = existing {
            request[key] = value.clone();
        }
    }
    Ok(())
}

pub async fn options(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> AppResult<Json<InterfaceOptions>> {
    auth.require("network:read")?;
    Ok(Json(state.hypervisor.interface_options().await?))
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> AppResult<Json<InterfaceReport>> {
    auth.require("vms:read")?;
    let vm = state
        .db
        .get_vm(&id)?
        .ok_or_else(|| AppError::NotFound("VM".into()))?;
    Ok(Json(state.hypervisor.interfaces(&vm.name).await?))
}

/// Called inside the create reservation guard. A failed publication removes
/// the provisional VM, releasing these bindings through the foreign key.
pub fn reserve(state: &AppState, vm_id: &str, request: &CreateVmRequest) -> AppResult<()> {
    nics::validate(request)?;
    state.db.with_transaction(TransactionBehavior::Immediate, |tx| {
        let reserved: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM vm_private_interfaces WHERE mac=?1)",
            [&request.mac_address],
            |row| row.get(0),
        )?;
        if reserved {
            return Err(AppError::Conflict("MAC is already assigned to a private NIC".into()));
        }
        for nic in nics::bindings(request) {
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO vm_private_interfaces(vm_id,network,address,mac,target)
                 SELECT ?1,?2,?3,?4,?5 WHERE NOT EXISTS (SELECT 1 FROM vms WHERE mac_address=?4 COLLATE NOCASE)",
                params![vm_id, nic.network, nic.address.to_string(), nic.mac, nic.target],
            )?;
            if inserted != 1 {
                return Err(AppError::Conflict("private address, MAC or TAP is already reserved".into()));
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn metadata_cannot_inject_or_erase_a_host_route() {
        let current = json!({"routed_network":{"tap":"tap-vx12345678"},"ssh_keys":["key"]});
        assert!(protect_metadata(None, &mut current.clone()).is_err());
        let mut patch = json!({"tags":["web"]});
        protect_metadata(Some(&current), &mut patch).unwrap();
        assert_eq!(patch["routed_network"], current["routed_network"]);
        assert_eq!(patch["ssh_keys"], current["ssh_keys"]);
        patch["routed_network"] = Value::Null;
        assert!(protect_metadata(Some(&current), &mut patch).is_err());
    }
}
