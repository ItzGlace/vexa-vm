//! Only library-backed optical media may be changed through the panel. The
//! backend receives paths from the service, never arbitrary HTTP input.
use std::path::{Path, PathBuf};
use uuid::Uuid;

use super::{HypervisorError, HypervisorResult, VmImage, VmInfo, VmPowerState};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Drive {
    pub target: String,
    pub source: Option<PathBuf>,
    /// False for an unused expansion slot, true for an existing CD-ROM.
    pub present: bool,
}

#[derive(Debug)]
pub struct Change {
    pub uuid: Uuid,
    pub target: String,
    pub expected: Option<PathBuf>,
    pub source: Option<PathBuf>,
}

pub fn valid_target(target: &str) -> bool {
    matches!(target, "sdb" | "sdc" | "sdd" | "sde" | "sdf")
}

pub fn check_identity(vm: &VmInfo, uuid: Uuid) -> HypervisorResult<()> {
    if vm.uuid != Some(uuid) || !vm.persistent {
        return Err(HypervisorError::Conflict(
            "the persistent domain identity changed; refresh inventory".into(),
        ));
    }
    Ok(())
}

impl Change {
    pub fn check<'a>(&self, vm: &VmInfo, drives: &'a [Drive]) -> HypervisorResult<&'a Drive> {
        check_identity(vm, self.uuid)?;
        if vm.state != VmPowerState::ShutOff {
            return Err(HypervisorError::Conflict(
                "shut down the VM before changing optical media".into(),
            ));
        }
        if !valid_target(&self.target) || self.source.as_ref().is_some_and(|path| !path.is_absolute()) {
            return Err(HypervisorError::InvalidInput(
                "invalid optical drive or source".into(),
            ));
        }
        let drive = drives
            .iter()
            .find(|item| item.target == self.target)
            .ok_or_else(|| HypervisorError::Conflict("optical drive is unavailable".into()))?;
        if drive.source != self.expected || drive.source == self.source {
            return Err(HypervisorError::Conflict(
                "drive contents changed; refresh media".into(),
            ));
        }
        Ok(drive)
    }
}

// sdb through sdd are reserved for installer, seed and driver media on
// reinstalls. Only add NEW devices at sde/sdf and never shadow a data disk.
fn expand(mut drives: Vec<Drive>, occupied: &[&str]) -> Vec<Drive> {
    for target in ["sde", "sdf"] {
        if !occupied.contains(&target) {
            drives.push(Drive {
                target: target.into(),
                source: None,
                present: false,
            });
        }
    }
    drives
}

pub fn initial_drives(image: &VmImage, seed: Option<&Path>) -> Vec<Drive> {
    let mut drives = Vec::new();
    let mut add = |target: &str, source: &Path| {
        drives.push(Drive {
            target: target.into(),
            source: Some(source.to_owned()),
            present: true,
        })
    };
    if let Some(path) = image.path().filter(|_| image.is_installer()) {
        add("sdb", path);
    }
    if let Some(path) = seed {
        add(if image.is_installer() { "sdc" } else { "sdb" }, path);
    }
    if let Some(path) = image.driver_iso() {
        add("sdd", path);
    }
    expand(drives, &[])
}

/// Parse LC_ALL=C domblklist --details --inactive. Preserve embedded spaces in
/// filenames, ignore host block devices and reserve any occupied target.
pub(super) fn parse_drives(output: &str) -> HypervisorResult<Vec<Drive>> {
    let mut drives = Vec::new();
    let mut occupied = Vec::new();
    for line in output.lines() {
        let mut rest = line.trim_start();
        let mut field = || {
            let (column, tail) = rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len()));
            rest = tail.trim_start();
            column
        };
        let kind = field();
        let device = field();
        let target = field();
        if !valid_target(target) {
            continue;
        }
        if occupied.contains(&target) || rest.is_empty() {
            return Err(HypervisorError::InvalidResponse(
                "ambiguous optical drive inventory".into(),
            ));
        }
        occupied.push(target);
        if kind == "file" && device == "cdrom" {
            drives.push(Drive {
                target: target.into(),
                source: (rest != "-").then(|| PathBuf::from(rest)),
                present: true,
            });
        }
    }
    Ok(expand(drives, &occupied))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserves_data_disks_and_reads_cdrom_paths_verbatim() {
        let drives = parse_drives(
            "Type Device Target Source\n-----------\nfile disk sde /data/disk\nfile cdrom sdb /media/a  b.iso\nfile cdrom sdd -\nblock cdrom sdc /dev/sr0\n"
        ).unwrap();
        assert_eq!(drives.len(), 3);
        assert_eq!(drives[0].source.as_deref(), Some(Path::new("/media/a  b.iso")));
        assert!(drives[1].present && drives[1].source.is_none());
        assert_eq!(drives[2].target, "sdf");
        assert!(!drives[2].present);
        assert!(parse_drives("file cdrom sdf -\nfile disk sdf /tmp/x").is_err());
        for bad in ["vda", "sda", "--live", "sdf\n", "sdb;"] {
            assert!(!valid_target(bad));
        }
    }
}
