//! Installation presets are versioned with the panel. Selecting a preset
//! never makes the image ready. All bytes still pass through ISO verification.
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    iso_is_ready, validate_local_image_path, AppError, AppResult, AppState, AuthContext, InstallMode,
    IsoImage,
};
use crate::services::iso_download::validate_sha256;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Template {
    id: String,
    name: String,
    os_family: String,
    version: Option<String>,
    source: String,
    url: Option<String>,
    sha256: Option<String>,
    cloud_init: bool,
    driver: Option<String>,
    note: Option<String>,
}

pub(super) fn list() -> AppResult<Vec<Template>> {
    serde_json::from_str(include_str!("image_templates.json"))
        .map_err(|_| AppError::Internal("invalid embedded image templates".into()))
}

/// The browser can choose a catalog ID and index, never a host file path.
#[derive(Default, Deserialize)]
pub(super) struct Selection {
    pub(super) template_id: Option<String>,
    pub(super) driver_image_id: Option<String>,
    pub(super) windows_image_index: Option<u32>,
}

impl Template {
    fn check_source(&self, url: Option<&str>, expected: Option<&str>) -> AppResult<String> {
        if url.is_some() && url != self.url.as_deref() {
            return Err(AppError::Validation(
                "use the template's exact URL, a local copy or an upload".into(),
            ));
        }
        let digest = validate_sha256(
            expected
                .ok_or_else(|| AppError::Validation("template imports require a trusted SHA-256".into()))?,
        )?;
        if self.sha256.as_ref().is_some_and(|pin| pin != &digest) {
            return Err(AppError::Validation(
                "checksum differs from the pinned release".into(),
            ));
        }
        Ok(digest)
    }
}

impl Selection {
    pub(super) fn apply(
        self,
        state: &AppState,
        auth: &AuthContext,
        image: &mut IsoImage,
        expected: Option<&str>,
    ) -> AppResult<()> {
        let driver = self.driver_image_id.as_deref().filter(|id| !id.is_empty());
        let Some(id) = self.template_id.filter(|id| !id.is_empty()) else {
            if driver.is_some() || self.windows_image_index.is_some() {
                return Err(AppError::Validation(
                    "choose a Windows installation template first".into(),
                ));
            }
            return Ok(());
        };
        let preset = list()?
            .into_iter()
            .find(|item| item.id == id)
            .ok_or_else(|| AppError::Validation("unknown installation template".into()))?;
        if image.source_url.is_some() == image.local_path.is_some() {
            return Err(AppError::Validation("choose exactly one image source".into()));
        }
        let digest = preset.check_source(image.source_url.as_deref(), expected)?;
        if image.checksum_sha256.as_ref() != Some(&digest) {
            return Err(AppError::Validation("image SHA-256 does not match".into()));
        }
        if !preset.cloud_init
            && image
                .local_path
                .as_ref()
                .is_some_and(|path| !path.to_ascii_lowercase().ends_with(".iso"))
        {
            return Err(AppError::Validation(
                "this installation template requires an ISO file".into(),
            ));
        }
        image.architecture = "x86_64".into();
        image.os_family = preset.os_family;
        image.version = preset.version;
        image.uefi = preset.driver.is_some();
        image.supports_cloud_init = preset.cloud_init;
        image.supports_guest_agent = false;
        image.install_mode = if preset.cloud_init {
            InstallMode::CloudInit
        } else {
            InstallMode::Manual
        };
        // Never inherit caller-supplied privileged provisioning metadata.
        let mut metadata = if preset.cloud_init {
            json!({"guest_tools_provisioner":"cloud-init"})
        } else {
            json!({})
        };
        match (driver, self.windows_image_index, preset.driver) {
            (None, None, _) => {}
            (Some(driver_id), Some(index @ 1..=64), Some(folder)) => {
                auth.require("isos:read")?;
                let media = state
                    .db
                    .get_iso(driver_id)?
                    .filter(|record| {
                        iso_is_ready(record)
                            && record.id == driver_id
                            && record.os_family == "virtio-win"
                            && record.install_mode == InstallMode::Manual
                            && record.architecture == "x86_64"
                    })
                    .ok_or_else(|| {
                        AppError::Validation("choose a verified VirtIO Windows driver ISO".into())
                    })?;
                let path = media.local_path.as_deref().unwrap_or_default();
                validate_local_image_path(state, path)?;
                if !path.to_ascii_lowercase().ends_with(".iso")
                    || media.checksum_sha256 == image.checksum_sha256
                {
                    return Err(AppError::Validation(
                        "a separate VirtIO driver ISO is required".into(),
                    ));
                }
                image.install_mode = InstallMode::Automatic;
                metadata = json!({
                    "unattended_installer": true,
                    "virtio_driver_iso": path,
                    "virtio_driver_sha256": media.checksum_sha256,
                    "windows_image_index": index,
                    "windows_driver_version": folder
                });
            }
            _ => {
                return Err(AppError::Validation(
                    "Windows unattended setup requires a driver ISO and an image index from 1 to 64".into(),
                ))
            }
        }
        image.metadata = metadata;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::iso_download::validate_source_url;

    #[test]
    fn every_download_has_a_unique_pin_and_an_official_source() {
        let templates = list().unwrap();
        let mut ids = std::collections::HashSet::new();
        assert_eq!(templates.iter().filter(|t| t.cloud_init).count(), 6);
        for template in templates {
            assert!(ids.insert(template.id.clone()));
            validate_source_url(&template.source).unwrap();
            assert_eq!(template.url.is_some(), template.sha256.is_some());
            assert!(template.check_source(None, None).is_err());
            assert!(template
                .check_source(Some("https://example.com/test.iso"), Some(&"0".repeat(64)))
                .is_err());
            if let Some(url) = template.url.as_deref() {
                validate_source_url(url).unwrap();
                let hash = template.sha256.as_deref().unwrap();
                assert_eq!(template.check_source(Some(url), Some(hash)).unwrap(), hash);
                assert_eq!(template.check_source(None, Some(hash)).unwrap(), hash);
                assert!(template.check_source(Some(url), Some(&"0".repeat(64))).is_err());
            }
        }
    }
}
