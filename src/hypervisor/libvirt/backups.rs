//! Linux cold exports. No disk name or image option comes from the backup API.
use super::*;
use crate::hypervisor::DiskBackup;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::{
        fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
};
use tokio::io::AsyncReadExt;

const BACKUPS: &str = ".vexa-backups";
const CHECK_TIME: Duration = Duration::from_secs(300);
const COPY_TIME: Duration = Duration::from_secs(900);

fn invalid() -> HypervisorError {
    HypervisorError::InvalidInput(
        "backup requires a clean managed qcow2 disk with at most one local image-library base".into(),
    )
}

fn unsafe_path() -> HypervisorError {
    HypervisorError::Conflict("backup storage permissions, ownership or file type are unsafe".into())
}

// Anchor reads and writes to open descriptors, even across an external rename.
// A child qemu-img reopens the parent's descriptors via procfs.
fn anchor(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd()))
}

fn private(meta: &fs::Metadata, mode: u32) -> bool {
    // SAFETY: geteuid takes no pointers and has no preconditions.
    meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o777 == mode
}

fn directory(storage: &Path) -> HypervisorResult<File> {
    let path = storage.join(BACKUPS);
    match fs::DirBuilder::new().mode(0o700).create(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e.into()),
        _ => {}
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    if !private(&dir.metadata()?, 0o700) {
        return Err(unsafe_path());
    }
    Ok(dir)
}

fn regular(path: &Path, backup: bool) -> HypervisorResult<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(unsafe_path());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || (backup && !private(&m, 0o600))
        || (!backup && fs::read_link(anchor(&file))? != path)
    {
        return Err(unsafe_path());
    }
    Ok(file)
}

struct Header {
    capacity: u64,
    base: Option<(PathBuf, &'static str)>,
}

// Read only the bounded prefix of the first cluster. Never let qemu-img discover
// an untrusted backing protocol, external data file, or nested chain itself.
fn header(file: &File) -> HypervisorResult<Header> {
    let mut fixed = [0u8; 104];
    file.read_exact_at(&mut fixed, 0)?;
    let int = |i: usize| u32::from_be_bytes(fixed[i..i + 4].try_into().unwrap());
    let long = |i: usize| u64::from_be_bytes(fixed[i..i + 8].try_into().unwrap());
    let version = int(4);
    if &fixed[..4] != b"QFI\xfb"
        || !matches!(version, 2 | 3)
        || !(9..=21).contains(&int(20))
        || long(24) == 0
        || int(32) != 0
        // Reject dirty/corrupt, external-data and unknown incompatible features.
        || (version == 3 && long(72) & !0x18 != 0)
    {
        return Err(invalid());
    }
    let mut result = Header {
        capacity: long(24),
        base: None,
    };
    let (offset, size) = (long(8), int(16));
    if offset == 0 && size == 0 {
        return Ok(result);
    }
    let mut pos = if version == 2 { 72 } else { int(100) as usize };
    if !(1..=1023).contains(&size)
        || offset > 65536
        || offset + u64::from(size) > 1u64 << int(20)
        || pos < 72
        || pos >= offset as usize
    {
        return Err(invalid());
    }
    let mut prefix = vec![0u8; offset as usize + size as usize];
    file.read_exact_at(&mut prefix, 0)?;
    let mut format = None;
    while pos + 8 <= offset as usize {
        let kind = u32::from_be_bytes(prefix[pos..pos + 4].try_into().unwrap());
        let len = u32::from_be_bytes(prefix[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if kind == 0 {
            break;
        }
        pos += 8;
        if len > offset as usize - pos {
            return Err(invalid());
        }
        if kind == 0xe2792aca {
            format = match (&prefix[pos..pos + len], format) {
                (b"qcow2", None) => Some("qcow2"),
                (b"raw", None) => Some("raw"),
                _ => return Err(invalid()),
            };
        }
        pos += (len + 7) & !7;
    }
    let name = std::str::from_utf8(&prefix[offset as usize..]).map_err(|_| invalid())?;
    let path = PathBuf::from(name);
    if !path.is_absolute() || name.chars().any(char::is_control) {
        return Err(invalid());
    }
    result.base = Some((path, format.ok_or_else(invalid)?));
    Ok(result)
}

fn source_options(file: &File, info: &Header, roots: &[PathBuf]) -> HypervisorResult<(String, Option<File>)> {
    let mut source = json!({
        "driver":"qcow2", "file":{"driver":"file","filename":anchor(file)}, "backing":null
    });
    let mut keep_open = None;
    if let Some((path, format)) = &info.base {
        // The first root is the image library. Other roots contain guest secrets.
        let root = fs::canonicalize(roots.first().ok_or_else(invalid)?)?;
        if fs::canonicalize(path)? != *path
            || !path.starts_with(root)
            || !matches!(
                path.extension().and_then(|v| v.to_str()),
                Some("qcow2" | "qcow" | "raw" | "img")
            )
        {
            return Err(invalid());
        }
        let base = regular(path, false)?;
        let mut node = json!({"driver":format, "file":{"driver":"file","filename":anchor(&base)}});
        if *format == "qcow2" {
            if header(&base)?.base.is_some() {
                return Err(invalid());
            }
            node["backing"] = Value::Null;
        }
        source["backing"] = node;
        keep_open = Some(base);
    }
    Ok((format!("json:{source}"), keep_open))
}

async fn digest(file: &File) -> HypervisorResult<DiskBackup> {
    let metadata = file.metadata()?;
    let size_bytes = metadata.len();
    let mut reader = tokio::fs::File::from_std(file.try_clone()?).take(size_bytes);
    let mut sha = Sha256::new();
    let mut chunk = vec![0u8; 1024 * 1024];
    let read = async {
        loop {
            let count = reader.read(&mut chunk).await?;
            if count == 0 {
                break;
            }
            sha.update(&chunk[..count]);
        }
        Ok::<(), std::io::Error>(())
    };
    timeout(COPY_TIME, read)
        .await
        .map_err(|_| HypervisorError::Timeout("hash-backup".into()))??;
    let after = file.metadata()?;
    if size_bytes == 0
        || reader.limit() != 0
        || after.len() != size_bytes
        || after.modified()? != metadata.modified()?
    {
        return Err(unsafe_path());
    }
    Ok(DiskBackup {
        size_bytes,
        sha256: format!("{:x}", sha.finalize()),
    })
}

impl LibvirtHypervisor {
    async fn backup_command(&self, op: &str, args: &[&str], limit: Duration) -> HypervisorResult<()> {
        let executable = self
            .qemu_img
            .as_ref()
            .ok_or_else(|| HypervisorError::BackendUnavailable("qemu-img is required for backups".into()))?;
        let mut command = Command::new(executable);
        command
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let status = timeout(limit, command.status())
            .await
            .map_err(|_| HypervisorError::Timeout(op.into()))??;
        if !status.success() {
            return Err(command_failure(
                op,
                "disk operation failed; check permissions, image integrity and space",
            ));
        }
        Ok(())
    }

    async fn checked_backup(&self, file: &File) -> HypervisorResult<DiskBackup> {
        if header(file)?.base.is_some() {
            return Err(invalid());
        }
        self.backup_command(
            "check-backup",
            &["check", "-q", "-f", "qcow2", &utf8_path(&anchor(file))?],
            CHECK_TIME,
        )
        .await?;
        digest(file).await
    }

    pub(super) async fn create_backup_impl(
        &self,
        name: &str,
        expected: Uuid,
        id: Uuid,
    ) -> HypervisorResult<DiskBackup> {
        validate_vm_name(name)?;
        let guard = self.mutation_lock.lock().await;
        let vm = self.inspect_vm(name).await?;
        if vm.state != VmPowerState::ShutOff || vm.uuid != Some(expected) {
            return Err(HypervisorError::Conflict(
                "backup requires the original VM to be fully shut down".into(),
            ));
        }
        let saved = self
            .virsh(
                "check-managed-save",
                &["list", "--all", "--managed-save", "--name"],
            )
            .await?;
        if saved.lines().any(|line| line.trim() == name) {
            return Err(HypervisorError::Conflict(
                "resume the saved VM and shut it down cleanly first".into(),
            ));
        }
        let path = self.managed_disk_path(name).await?;
        if vm.disk_path.as_ref() != Some(&path) {
            return Err(invalid());
        }
        let source = regular(&path, false)?;
        let info = header(&source)?;
        let (options, _base) = source_options(&source, &info, &self.config.image_roots)?;
        let dir = directory(&self.storage_root().await?)?;
        let root = anchor(&dir);
        let destination = root.join(format!("{id}.qcow2"));
        self.ensure_new_disk_target(&destination)
            .await
            .map_err(|_| unsafe_path())?;
        let free = crate::host::filesystem_available_bytes(&root)
            .await
            .map_err(|_| HypervisorError::Conflict("could not verify backup storage capacity".into()))?;
        if free
            < info
                .capacity
                .saturating_add(info.capacity / 16)
                .saturating_add(2 * GIB)
        {
            return Err(HypervisorError::Conflict(
                "insufficient space for a standalone disk plus storage reserve".into(),
            ));
        }
        let temporary = tempfile::Builder::new().prefix(".partial-").tempfile_in(&root)?;
        self.backup_command(
            "export-backup",
            &[
                "convert",
                "-q",
                "-O",
                "qcow2",
                &options,
                &utf8_path(temporary.path())?,
            ],
            COPY_TIME,
        )
        .await?;
        drop(guard);
        let file = regular(temporary.path(), true)?;
        if header(&file)?.capacity != info.capacity {
            return Err(invalid());
        }
        file.sync_all()?;
        let result = self.checked_backup(&file).await?;
        temporary
            .persist_noclobber(destination)
            .map_err(|e| HypervisorError::Io(e.error))?;
        dir.sync_all()?;
        Ok(result)
    }

    pub(super) async fn read_backup_impl(&self, id: Uuid) -> HypervisorResult<DiskBackup> {
        let dir = directory(&self.storage_root().await?)?;
        let file = regular(&anchor(&dir).join(format!("{id}.qcow2")), true)?;
        self.checked_backup(&file).await
    }

    pub(super) async fn prune_backup_impl(&self, id: Uuid, checksum: &str) -> HypervisorResult<()> {
        let dir = directory(&self.storage_root().await?)?;
        let path = anchor(&dir).join(format!("{id}.qcow2"));
        let file = regular(&path, true)?;
        let before = file.metadata()?;
        if digest(&file).await?.sha256 != checksum {
            return Err(HypervisorError::Conflict(
                "retention refused a changed backup".into(),
            ));
        }
        let _guard = self.mutation_lock.lock().await;
        let current = regular(&path, true)?.metadata()?;
        let original = file.metadata()?;
        if (current.dev(), current.ino()) != (original.dev(), original.ino())
            || before.modified()? != original.modified()?
            || before.len() != original.len()
        {
            return Err(unsafe_path());
        }
        fs::remove_file(path)?;
        dir.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn image(path: &Path, base: Option<&str>) {
        let mut buf = [0_u8; 4096];
        buf[..4].copy_from_slice(b"QFI\xfb");
        buf[4..8].copy_from_slice(&3u32.to_be_bytes());
        buf[20..24].copy_from_slice(&16u32.to_be_bytes());
        buf[24..32].copy_from_slice(&GIB.to_be_bytes());
        buf[100..104].copy_from_slice(&104u32.to_be_bytes());
        if let Some(value) = base {
            buf[8..16].copy_from_slice(&128u64.to_be_bytes());
            buf[16..20].copy_from_slice(&(value.len() as u32).to_be_bytes());
            buf[104..108].copy_from_slice(&0xe2792acau32.to_be_bytes());
            buf[108..112].copy_from_slice(&5u32.to_be_bytes());
            buf[112..117].copy_from_slice(b"qcow2");
            buf[128..128 + value.len()].copy_from_slice(value.as_bytes());
        }
        fs::write(path, buf).unwrap();
    }

    #[test]
    fn rejects_embedded_protocols_nested_bases_and_external_data() {
        let tmp = tempfile::tempdir().unwrap();
        let disk = tmp.path().join("vm.qcow2");
        let base = tmp.path().join("base.img");
        image(&disk, Some("nbd://example.invalid/guest"));
        assert!(header(&File::open(&disk).unwrap()).is_err());
        image(&disk, Some(base.to_str().unwrap()));
        image(&base, None);
        let file = regular(&disk, false).unwrap();
        let info = header(&file).unwrap();
        assert_eq!(info.capacity, GIB);
        let roots = vec![tmp.path().to_owned()];
        let (opts, _) = source_options(&file, &info, &roots).unwrap();
        assert!(!opts.contains("base.img"));
        let elsewhere = tempfile::tempdir().unwrap();
        assert!(source_options(&file, &info, &[elsewhere.path().to_owned()]).is_err());
        image(&base, Some("/other/disk.qcow2"));
        assert!(source_options(&file, &info, &roots).is_err());
        image(&base, None);
        let writable = OpenOptions::new().write(true).open(&base).unwrap();
        writable.write_all_at(&4u64.to_be_bytes(), 72).unwrap();
        assert!(source_options(&file, &info, &roots).is_err());
    }

    #[tokio::test]
    async fn retention_refuses_aliases_unsafe_modes_and_changed_content() {
        let tmp = tempfile::tempdir().unwrap();
        let storage = tmp.path().to_owned();
        let backend =
            LibvirtHypervisor::new(LibvirtConfig::new("qemu:///system", &storage, vec![], "br0")).unwrap();
        let dir = directory(&storage).unwrap();
        let id = Uuid::new_v4();
        let path = anchor(&dir).join(format!("{id}.qcow2"));
        let outside = storage.join("fixture");
        fs::write(&outside, b"fixture").unwrap();
        symlink(&outside, &path).unwrap();
        assert!(backend.prune_backup_impl(id, "invalid").await.is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&outside, &path).unwrap();
        assert!(regular(&path, true).is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"backup").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(regular(&path, true).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(backend.prune_backup_impl(id, "wrong").await.is_err());
        let expected = format!("{:x}", Sha256::digest(b"backup"));
        backend.prune_backup_impl(id, &expected).await.unwrap();
        assert!(!path.exists());
        assert_eq!(fs::read(outside).unwrap(), b"fixture");
    }

    #[tokio::test]
    async fn qemu_img_flattens_an_isolated_overlay_when_installed() {
        let tmp = tempfile::tempdir().unwrap();
        let storage = tmp.path().to_owned();
        let backend = LibvirtHypervisor::new(LibvirtConfig::new(
            "qemu:///system",
            &storage,
            vec![storage.clone()],
            "br0",
        ))
        .unwrap();
        if backend.qemu_img.is_none() {
            return;
        }
        let base = storage.join("base.qcow2");
        let overlay = storage.join("guest.qcow2");
        backend
            .backup_command(
                "test-base",
                &["create", "-f", "qcow2", base.to_str().unwrap(), "2M"],
                CHECK_TIME,
            )
            .await
            .unwrap();
        backend
            .backup_command(
                "test-overlay",
                &[
                    "create",
                    "-f",
                    "qcow2",
                    "-F",
                    "qcow2",
                    "-b",
                    base.to_str().unwrap(),
                    overlay.to_str().unwrap(),
                    "4M",
                ],
                CHECK_TIME,
            )
            .await
            .unwrap();
        let source = regular(&overlay, false).unwrap();
        let (opts, _hold) =
            source_options(&source, &header(&source).unwrap(), &backend.config.image_roots).unwrap();
        let dir = directory(&storage).unwrap();
        let temp = tempfile::NamedTempFile::new_in(anchor(&dir)).unwrap();
        backend
            .backup_command(
                "test-export",
                &[
                    "convert",
                    "-q",
                    "-O",
                    "qcow2",
                    &opts,
                    temp.path().to_str().unwrap(),
                ],
                CHECK_TIME,
            )
            .await
            .unwrap();
        let id = Uuid::new_v4();
        temp.persist_noclobber(anchor(&dir).join(format!("{id}.qcow2")))
            .unwrap();
        fs::remove_file(base).unwrap();
        let info = backend.read_backup_impl(id).await.unwrap();
        assert_eq!(info.sha256.len(), 64);
        assert!(info.size_bytes > 0);
    }
}
