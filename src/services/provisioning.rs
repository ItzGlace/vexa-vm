//! First-boot plans are VM-bound, encrypted and consumed by the create worker.
//! The host serializes data for a seed ISO. Only guest software runs scripts.

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    extract::{Path, State},
    Extension, Json,
};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    db::Database,
    error::{AppError, AppResult},
    hypervisor::VmImage,
    models::{AdminRole, InstallMode, NewAuditEvent, NewVm, Vm, VmState},
    routes::auth::AuthContext,
    security::Security,
    state::{normalize_guest_locale, validate_timezone_name, AppState},
};

mod scripts;
mod templates;
mod tracking;
pub use templates::{delete_template, load_template, save_template, templates};
pub use tracking::{probe, retry, status};

pub fn authorize(auth: &AuthContext) -> AppResult<()> {
    auth.require("vms:create")?;
    if auth.actor_type != "admin"
        || auth.session_hash.is_none()
        || !auth.admin.as_ref().is_some_and(|a| {
            a.enabled && a.id == auth.actor_id && matches!(a.role, AdminRole::SuperAdmin | AdminRole::Admin)
        })
    {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

fn audit(
    state: &AppState,
    auth: &AuthContext,
    action: &str,
    kind: &str,
    id: &str,
    success: bool,
) -> AppResult<()> {
    state.db.append_audit(&NewAuditEvent {
        actor_type: auth.actor_type.into(),
        actor_id: Some(auth.actor_id.clone()),
        action: action.into(),
        resource_type: kind.into(),
        resource_id: Some(id.into()),
        request_id: auth.request_id.clone(),
        source_ip: auth.source_ip.clone(),
        user_agent: auth.user_agent.clone(),
        success,
        details: json!({}),
    })?;
    Ok(())
}

fn default_timeout() -> u32 {
    600
}

// No Debug implementation: scripts and variable values can contain secrets.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    platform: String,
    #[serde(default)]
    script: String,
    #[serde(default)]
    variables: BTreeMap<String, String>,
    #[serde(default = "default_timeout")]
    timeout_seconds: u32,
    locale: Option<String>,
    timezone: Option<String>,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    upgrade: bool,
    #[serde(default)]
    users: Vec<String>,
    #[serde(default)]
    user_data: BTreeMap<String, Value>,
}

fn invalid(message: &str) -> AppError {
    AppError::Validation(message.into())
}

impl Plan {
    fn has_script(&self) -> bool {
        !self.script.trim().is_empty()
    }

    fn validate(&self) -> AppResult<()> {
        if !matches!(self.platform.as_str(), "linux" | "windows") {
            return Err(invalid("provisioning platform must be linux or windows"));
        }
        if self.script.len() > 65536
            || self.script.contains('\0')
            || !(30..=7200).contains(&self.timeout_seconds)
        {
            return Err(invalid(
                "scripts allow up to 64 KiB without NUL and a timeout of 30–7200 seconds",
            ));
        }
        if self.variables.len() > 32
            || (!self.has_script() && !self.variables.is_empty())
            || self.variables.iter().any(|(name, value)| {
                name.len() > 32
                    || !name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
                    || !name
                        .bytes()
                        .all(|v| v.is_ascii_uppercase() || v.is_ascii_digit() || v == b'_')
                    || value.len() > 4096
                    || value.contains('\0')
            })
        {
            return Err(invalid(
                "script variables require a script and up to 32 uppercase names with 4 KiB values",
            ));
        }
        let linux_settings = self.locale.is_some()
            || self.timezone.is_some()
            || !self.packages.is_empty()
            || self.upgrade
            || !self.users.is_empty()
            || !self.user_data.is_empty();
        if self.platform == "windows" && linux_settings {
            return Err(invalid(
                "Cloudbase-Init accepts PowerShell scripts and variables only",
            ));
        }
        if !self.has_script() && !linux_settings {
            return Err(invalid("select at least one provisioning option"));
        }
        if let Some(tz) = &self.timezone {
            validate_timezone_name(tz)?;
        }
        if let Some(locale) = &self.locale {
            normalize_guest_locale(locale)?;
        }
        if self.packages.len() > 64
            || self.packages.iter().any(|pkg| {
                pkg.len() > 96
                    || !pkg.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                    || !pkg
                        .bytes()
                        .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'+' | b'.' | b'_' | b'-'))
            })
        {
            return Err(invalid(
                "use at most 64 distribution package names without flags or URLs",
            ));
        }
        if self.users.len() > 16
            || self.users.iter().enumerate().any(|(i, user)| {
                user.len() > 31
                    || user == "root"
                    || self.users[..i].contains(user)
                    || !user
                        .as_bytes()
                        .first()
                        .is_some_and(|v| v.is_ascii_lowercase() || *v == b'_')
                    || !user
                        .bytes()
                        .all(|v| v.is_ascii_lowercase() || v.is_ascii_digit() || matches!(v, b'_' | b'-'))
            })
        {
            return Err(invalid("use at most 16 unique non-root Linux account names"));
        }
        // Positive list keeps credentials, instance identity, networking, output,
        // guest-agent files and script order under the seed generator's control.
        if serde_json::to_vec(&self.user_data)
            .map_err(|_| invalid("invalid user data"))?
            .len()
            > 32768
            || self.user_data.iter().any(|(key, value)| !match key.as_str() {
                "apt" | "yum_repos" | "snap" | "ca_certs" | "growpart" => value.is_object(),
                "ssh_import_id" => value
                    .as_array()
                    .is_some_and(|ids| ids.iter().all(Value::is_string)),
                "resize_rootfs" => value.is_boolean(),
                _ => false,
            })
        {
            return Err(invalid(
                "invalid cloud-config extension, unsupported key or more than 32 KiB",
            ));
        }
        Ok(())
    }

    pub fn validate_create(
        &self,
        state: &AppState,
        spec: &NewVm,
        source: &VmImage,
        agent_channel: bool,
    ) -> AppResult<()> {
        self.validate()?;
        if self.has_script() && !agent_channel {
            return Err(invalid(
                "enable the QEMU Guest Agent channel to monitor and retry startup scripts",
            ));
        }
        let image = spec
            .iso_id
            .as_deref()
            .map(|id| state.db.get_iso(id))
            .transpose()?
            .flatten()
            .ok_or_else(|| invalid("provisioning requires a catalog cloud image"))?;
        let windows = image.os_family.to_ascii_lowercase().contains("windows");
        if !matches!(source, VmImage::Qcow2 { .. } | VmImage::Raw { .. })
            || image.install_mode == InstallMode::Manual
            || !image.supports_cloud_init
            || windows != (self.platform == "windows")
        {
            return Err(invalid(
                "the selected image is incompatible with this provisioning plan",
            ));
        }
        let provisioner = image
            .metadata
            .get("guest_tools_provisioner")
            .and_then(Value::as_str)
            .map(|p| p.trim().to_ascii_lowercase());
        if !matches!(
            (windows, provisioner.as_deref()),
            (
                true,
                Some("cloudbase-init" | "cloudbase_nocloud" | "cloudbase-init-nocloud")
            ) | (false, None | Some("cloud-init" | "cloud_init"))
        ) {
            return Err(invalid(
                "select an image declaring a compatible cloud-init or Cloudbase-Init NoCloud provisioner",
            ));
        }
        if self.users.contains(&spec.root_username) {
            return Err(invalid("additional users cannot include the guest administrator"));
        }
        Ok(())
    }

    fn encrypt(&self, security: &Security, context: &str) -> AppResult<String> {
        let raw = serde_json::to_string(self).map_err(|_| invalid("could not encode provisioning plan"))?;
        security.encrypt_secret(&raw, context)
    }

    fn decrypt(security: &Security, envelope: &str, context: &str) -> AppResult<Self> {
        let raw = security.decrypt_secret(envelope, context)?;
        let plan: Self = serde_json::from_str(&raw)
            .map_err(|_| AppError::Internal("stored provisioning plan is malformed".into()))?;
        plan.validate()?;
        Ok(plan)
    }

    pub fn stage(&self, state: &AppState, vm_id: &str) -> AppResult<()> {
        let generation = Uuid::new_v4().to_string();
        let encrypted = self.encrypt(&state.security, &format!("vm:{vm_id}:provisioning:{generation}"))?;
        state.db.with_connection(|db| {
            db.execute(
                "INSERT INTO vm_provisioning(vm_id, generation, platform, has_script, envelope, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'staged')",
                params![vm_id, generation, self.platform, self.has_script(), encrypted],
            )?;
            Ok(())
        })
    }
}

pub(super) struct Seed {
    plan: Plan,
    generation: String,
}

pub(super) fn staged(state: &AppState, vm_id: &str) -> AppResult<Option<Seed>> {
    let row = state.db.with_connection(|db| {
        Ok(db
            .query_row(
                "SELECT generation, envelope FROM vm_provisioning WHERE vm_id=?1 AND status='staged'",
                [vm_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?)
    })?;
    let Some((generation, envelope)) = row else {
        return Ok(None);
    };
    let context = format!("vm:{vm_id}:provisioning:{generation}");
    let plan = Plan::decrypt(&state.security, &envelope, &context)?;
    let generation = Uuid::parse_str(&generation)
        .map_err(|_| invalid("invalid provisioning generation"))?
        .to_string();
    Ok(Some(Seed { plan, generation }))
}

pub(super) fn finish_create(database: &Database, vm_id: &str, status: &str) -> AppResult<()> {
    database.with_connection(|db| {
        db.execute(
            "UPDATE vm_provisioning SET envelope=NULL, status=?2, revision=revision+1
             WHERE vm_id=?1 AND status='staged'",
            params![vm_id, status],
        )?;
        Ok(())
    })
}

pub(super) fn retire(database: &Database, vm_id: &str) -> AppResult<()> {
    database.with_connection(|db| {
        db.execute("DELETE FROM vm_provisioning WHERE vm_id=?1", [vm_id])?;
        Ok(())
    })
}

impl Seed {
    pub(super) fn timezone(&self) -> Option<String> {
        self.plan.timezone.as_deref().map(|tz| tz.trim().to_owned())
    }

    pub(super) fn locale(&self) -> Option<String> {
        self.plan.locale.clone()
    }

    pub(super) fn windows(&self, data: &mut String) -> AppResult<()> {
        if self.plan.platform != "windows" {
            return Err(invalid("a Linux plan cannot be applied to a Windows guest"));
        }
        scripts::windows(data, &self.plan, &self.generation);
        Ok(())
    }
}

pub(super) struct LinuxSeed<'a> {
    seed: Option<&'a Seed>,
    agent: bool,
}

impl<'a> LinuxSeed<'a> {
    pub(super) fn new(seed: Option<&'a Seed>, install_agent: bool) -> AppResult<Self> {
        if seed.is_some_and(|s| s.plan.platform != "linux") {
            return Err(invalid("a Windows plan cannot be applied to a Linux guest"));
        }
        Ok(Self {
            seed,
            agent: install_agent || seed.is_some_and(|s| s.plan.has_script()),
        })
    }

    pub(super) fn after_admin(&self, data: &mut String) -> AppResult<()> {
        let encode = |v: &Value| serde_json::to_string(v).map_err(|_| invalid("invalid cloud-config data"));
        let mut packages = Vec::new();
        if let Some(seed) = self.seed {
            for user in &seed.plan.users {
                data.push_str(&format!(
                    "  - name: {}\n    lock_passwd: true\n    shell: /bin/bash\n",
                    encode(&json!(user))?
                ));
            }
            if seed.plan.upgrade {
                data.push_str("package_upgrade: true\n");
            }
            packages.clone_from(&seed.plan.packages);
            for (key, value) in &seed.plan.user_data {
                data.push_str(&format!("{key}: {}\n", encode(value)?));
            }
        }
        if self.agent && !packages.iter().any(|pkg| pkg == "qemu-guest-agent") {
            packages.push("qemu-guest-agent".to_string());
        }
        if !packages.is_empty() || self.seed.is_some_and(|s| s.plan.upgrade) {
            data.push_str("package_update: true\n");
            if !packages.is_empty() {
                data.push_str(&format!("packages: {}\n", encode(&json!(packages))?));
            }
        }
        Ok(())
    }

    pub(super) fn files(&self, data: &mut String) {
        if let Some(seed) = self.seed.filter(|s| s.plan.has_script()) {
            scripts::linux(data, &seed.plan, &seed.generation);
        }
    }

    pub(super) fn commands(&self, data: &mut String) {
        if self.agent {
            data.push_str("  - [systemctl, enable, --now, qemu-guest-agent.service]\n");
        }
        if let Some(seed) = self.seed.filter(|s| s.plan.has_script()) {
            scripts::linux_start(data, &seed.generation);
        }
    }
}

#[cfg(test)]
mod tests;
