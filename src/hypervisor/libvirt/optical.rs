//! Offline single-device operations. Never redefine a complete domain.
use super::*;
use crate::hypervisor::media::{check_identity, parse_drives, Change, Drive};

impl LibvirtHypervisor {
    pub(super) async fn read_optical_drives(&self, name: &str) -> HypervisorResult<Vec<Drive>> {
        validate_vm_name(name)?;
        let output = self
            .virsh(
                "list-optical-drives",
                &["domblklist", name, "--inactive", "--details"],
            )
            .await?;
        parse_drives(&output)
    }

    pub(super) async fn apply_media_change(&self, name: &str, change: Change) -> HypervisorResult<()> {
        let _guard = self.mutation_lock.lock().await;
        let vm = self.inspect_vm(name).await?;
        let uuid = change.uuid.to_string();
        let drives = self.read_optical_drives(&uuid).await?;
        let drive = change.check(&vm, &drives)?;
        let target = drive.target.as_str();
        if let Some(path) = change.source.as_deref() {
            if self.validate_source_path(path).await? != path {
                return Err(HypervisorError::Conflict("the image path changed".into()));
            }
            let source = utf8_path(path)?;
            if drive.present {
                let action = if drive.source.is_some() {
                    "--update"
                } else {
                    "--insert"
                };
                self.virsh(
                    "mount-optical-media",
                    &["change-media", &uuid, target, &source, action, "--config"],
                )
                .await?;
            } else {
                let xml = format!(
                    "<disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='{}'/><target dev='{target}' bus='sata'/><readonly/></disk>",
                    xml_escape(&source)
                );
                self.virsh_with_input(
                    "attach-optical-drive",
                    &["attach-device", &uuid, "/dev/stdin", "--config"],
                    xml.as_bytes(),
                )
                .await?;
            }
        } else {
            self.virsh(
                "eject-optical-media",
                &["change-media", &uuid, target, "--eject", "--config"],
            )
            .await?;
        }
        if !self
            .read_optical_drives(&uuid)
            .await?
            .iter()
            .any(|item| item.target == target && item.present && item.source == change.source)
        {
            return Err(HypervisorError::Conflict(
                "persistent media could not be verified; refresh before retrying".into(),
            ));
        }
        Ok(())
    }

    pub(super) async fn apply_autostart(
        &self,
        name: &str,
        uuid: Uuid,
        enabled: bool,
    ) -> HypervisorResult<bool> {
        let _guard = self.mutation_lock.lock().await;
        let vm = self.inspect_vm(name).await?;
        check_identity(&vm, uuid)?;
        if vm.autostart != enabled {
            let id = uuid.to_string();
            let mut args = vec!["autostart", &id];
            if !enabled {
                args.push("--disable");
            }
            self.virsh("set-autostart", &args).await?;
        }
        Ok(vm.autostart)
    }
}
