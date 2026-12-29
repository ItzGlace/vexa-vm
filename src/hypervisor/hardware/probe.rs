//! Read-only feature discovery for the local KVM backend.
use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};
use tokio::fs;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HardwareCapabilities {
    pub online_cpus: Vec<u32>,
    pub max_vcpus: u32,
    pub cpu_models: Vec<String>,
    pub nested_feature: Option<String>,
    pub hugepages_free_mib: u64,
    pub secure_boot: bool,
    pub tpm2: bool,
    pub max_disk_queues: u32,
    pub iothreads: bool,
    pub hyperv: bool,
    pub uefi: bool,
    pub numa_nodes: Vec<u32>,
    pub mock: bool,
    pub ssd: bool,
    pub disk_multiqueue: bool,
}

impl HardwareCapabilities {
    pub(crate) fn mock() -> Self {
        Self {
            online_cpus: (0..16).collect(),
            max_vcpus: 512,
            cpu_models: ["host-passthrough", "host-model", "Haswell-noTSX"]
                .into_iter()
                .map(String::from)
                .collect(),
            nested_feature: Some("vmx".into()),
            hugepages_free_mib: 16384,
            secure_boot: true,
            tpm2: true,
            max_disk_queues: 16,
            iothreads: true,
            hyperv: true,
            uefi: true,
            numa_nodes: vec![0, 1],
            mock: true,
            ssd: true,
            disk_multiqueue: true,
        }
    }

    pub(crate) async fn discover(domcaps: &str, version: &str) -> Self {
        let mut caps = Self::parse(domcaps, version);
        // Prior to libvirt 12.1 loader.secure alone did not guarantee that
        // a usable NVRAM template with enrolled keys was installed.
        if caps.secure_boot && !domcaps.contains("<firmwareFeatures") {
            caps.secure_boot = enrolled_firmware(domcaps).await;
        }
        caps.online_cpus = online("/sys/devices/system/cpu/online").await;
        caps.numa_nodes = online("/sys/devices/system/node/online").await;
        if caps.disk_multiqueue {
            caps.max_disk_queues = caps.online_cpus.len().min(32) as u32;
        }
        for (module, feature) in [("kvm_intel", "vmx"), ("kvm_amd", "svm")] {
            let path = format!("/sys/module/{module}/parameters/nested");
            if fs::read_to_string(path)
                .await
                .is_ok_and(|s| matches!(s.trim(), "Y" | "1" | "y"))
            {
                caps.nested_feature = Some(feature.into());
                break;
            }
        }
        let pool = "/sys/kernel/mm/hugepages/hugepages-2048kB";
        let free = read_count(&format!("{pool}/free_hugepages")).await;
        let reserved = read_count(&format!("{pool}/resv_hugepages")).await;
        if let (Some(free), Some(reserved)) = (free, reserved) {
            caps.hugepages_free_mib = free.saturating_sub(reserved).saturating_mul(2);
        }
        caps
    }

    fn parse(domcaps: &str, version: &str) -> Self {
        let mut caps = Self::default();
        let Ok(doc) = Document::parse(domcaps) else {
            return caps;
        };
        let root = doc.root_element();
        if !root.has_tag_name("domainCapabilities")
            || !root
                .children()
                .any(|n| n.has_tag_name("domain") && n.text() == Some("kvm"))
            || !root
                .children()
                .any(|n| n.has_tag_name("arch") && n.text() == Some("x86_64"))
        {
            return caps;
        }
        let libvirt = release(version, "Running against daemon:")
            .or_else(|| release(version, "Using API:"))
            .unwrap_or_default();
        let qemu = release(version, "Running hypervisor:").unwrap_or_default();
        caps.ssd = libvirt >= (7, 3) && qemu >= (4, 2);
        caps.disk_multiqueue = libvirt >= (3, 9) && qemu >= (2, 7);
        caps.max_vcpus = root
            .children()
            .find(|n| n.has_tag_name("vcpu"))
            .and_then(|n| n.attribute("max")?.parse::<u32>().ok())
            .unwrap_or(0)
            .min(512);
        caps.iothreads = root
            .children()
            .any(|n| n.has_tag_name("iothread") && supported(n));
        for mode in root
            .children()
            .filter(|n| n.has_tag_name("cpu"))
            .flat_map(|n| n.children())
            .filter(|n| n.has_tag_name("mode") && supported(*n))
        {
            match mode.attribute("name") {
                Some(name @ ("host-passthrough" | "host-model")) => caps.cpu_models.push(name.into()),
                Some("custom") => {
                    for model in mode.children().filter(|n| {
                        n.has_tag_name("model")
                            && n.attribute("usable") == Some("yes")
                            && n.attribute("deprecated") != Some("yes")
                    }) {
                        if let Some(name) = model.text().filter(|s| {
                            !s.is_empty()
                                && s.len() <= 128
                                && s.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"-_+.".contains(&b))
                        }) {
                            caps.cpu_models.push(name.into());
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(os) = root.children().find(|n| n.has_tag_name("os") && supported(*n)) {
            caps.uefi = has_value(os, "firmware", "efi");
            caps.secure_boot = caps.uefi
                && libvirt >= (8, 6)
                && match os.children().find(|n| n.has_tag_name("firmwareFeatures")) {
                    Some(n) => {
                        supported(n)
                            && has_value(n, "secureBoot", "yes")
                            && has_value(n, "enrolledKeys", "yes")
                    }
                    None => os
                        .children()
                        .any(|n| n.has_tag_name("loader") && supported(n) && has_value(n, "secure", "yes")),
                };
        }
        caps.tpm2 = root.descendants().any(|n| {
            n.has_tag_name("tpm")
                && supported(n)
                && has_value(n, "model", "tpm-crb")
                && has_value(n, "backendModel", "emulator")
                && has_value(n, "backendVersion", "2.0")
        });
        // Older libvirt versions omit the Hyper-V feature list. Only use the
        // long-standing relaxed, vapic and spinlocks flags on x86 KVM.
        caps.hyperv = match root.descendants().find(|n| n.has_tag_name("hyperv")) {
            Some(hv) => {
                supported(hv)
                    && ["relaxed", "vapic", "spinlocks"]
                        .iter()
                        .all(|flag| has_value(hv, "features", flag))
            }
            None => libvirt >= (3, 9) && qemu >= (2, 7),
        };
        caps
    }
}

async fn enrolled_firmware(domcaps: &str) -> bool {
    for dir in ["/etc/qemu/firmware", "/usr/share/qemu/firmware"] {
        let Ok(mut files) = fs::read_dir(dir).await else {
            continue;
        };
        while let Ok(Some(file)) = files.next_entry().await {
            if !file.file_name().to_string_lossy().ends_with(".json") {
                continue;
            }
            let Ok(bytes) = fs::read(file.path()).await else {
                continue;
            };
            let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                continue;
            };
            let Some(features) = json["features"].as_array() else {
                continue;
            };
            let Some(loader) = json
                .pointer("/mapping/executable/filename")
                .and_then(|v| v.as_str())
            else {
                continue;
            };
            if features.iter().any(|v| v == "secure-boot")
                && features.iter().any(|v| v == "enrolled-keys")
                && domcaps.contains(&format!("<value>{loader}</value>"))
            {
                return true;
            }
        }
    }
    false
}

fn supported(n: Node<'_, '_>) -> bool {
    n.attribute("supported") == Some("yes")
}

fn has_value(n: Node<'_, '_>, key: &str, value: &str) -> bool {
    n.children().any(|e| {
        e.has_tag_name("enum")
            && e.attribute("name") == Some(key)
            && e.children()
                .any(|v| v.has_tag_name("value") && v.text() == Some(value))
    })
}

fn release(version: &str, prefix: &str) -> Option<(u32, u32)> {
    let line = version
        .lines()
        .find_map(|line| line.trim().strip_prefix(prefix))?;
    let mut components = line
        .split_whitespace()
        .find(|s| s.starts_with(|c: char| c.is_ascii_digit()))?
        .split('.');
    Some((components.next()?.parse().ok()?, components.next()?.parse().ok()?))
}

async fn read_count(path: &str) -> Option<u64> {
    fs::read_to_string(path).await.ok()?.trim().parse().ok()
}

async fn online(path: &str) -> Vec<u32> {
    parse_ids(&fs::read_to_string(path).await.unwrap_or_default()).unwrap_or_default()
}

fn parse_ids(raw: &str) -> Option<Vec<u32>> {
    let mut ids = Vec::new();
    for piece in raw.trim().split(',') {
        let (a, b) = piece.split_once('-').unwrap_or((piece, piece));
        let (start, end) = (a.parse::<u32>().ok()?, b.parse::<u32>().ok()?);
        if end > 65535 || start > end || ids.last().is_some_and(|last| *last >= start) {
            return None;
        }
        ids.extend(start..=end);
    }
    Some(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERSION: &str =
        "Using API: QEMU 10.0.0\nRunning hypervisor: QEMU 8.2.2\nRunning against daemon: 9.8.0";
    const CAPS: &str = r#"<domainCapabilities>
        <domain>kvm</domain><arch>x86_64</arch><vcpu max='288'/>
        <iothread supported='yes'/>
        <os supported='yes'><enum name='firmware'><value>efi</value></enum>
          <firmwareFeatures supported='yes'>
            <enum name='secureBoot'><value>yes</value></enum>
            <enum name='enrolledKeys'><value>no</value></enum>
          </firmwareFeatures>
        </os>
        <cpu><mode name='host-passthrough' supported='yes'/>
          <mode name='host-model' supported='no'/>
          <mode name='custom' supported='yes'>
            <model usable='yes'>Haswell-noTSX</model><model usable='no'>not-usable</model>
            <model usable='yes'>quote&amp;escape</model><model usable='unknown'>unknown</model>
          </mode>
        </cpu>
        <devices><tpm supported='yes'>
          <enum name='model'><value>tpm-crb</value></enum>
          <enum name='backendModel'><value>emulator</value></enum>
          <enum name='backendVersion'><value>2.0</value></enum>
        </tpm></devices>
        <features><hyperv supported='no'/></features>
    </domainCapabilities>"#;

    #[test]
    fn filters_cpu_models_and_requires_complete_feature_sets() {
        let caps = HardwareCapabilities::parse(CAPS, VERSION);
        assert_eq!(caps.cpu_models, ["host-passthrough", "Haswell-noTSX"]);
        assert_eq!(caps.max_vcpus, 288);
        assert!(caps.tpm2 && caps.iothreads && caps.uefi && caps.ssd && caps.disk_multiqueue);
        assert!(!caps.secure_boot && !caps.hyperv && !caps.mock);
        let more = CAPS
            .replace("<value>no</value>", "<value>yes</value>")
            .replace("2.0", "1.2");
        let caps = HardwareCapabilities::parse(&more, VERSION);
        assert!(caps.secure_boot && !caps.tpm2);
    }

    #[test]
    fn old_daemon_and_invalid_capabilities_fail_closed() {
        let old = HardwareCapabilities::parse(CAPS, &VERSION.replace("9.8.0", "3.8.0"));
        assert!(!old.disk_multiqueue && !old.ssd);
        let invalid = HardwareCapabilities::parse("<malformed", VERSION);
        assert!(invalid.cpu_models.is_empty() && !invalid.uefi && !invalid.tpm2);
    }

    #[test]
    fn handles_sparse_online_cpu_masks() {
        assert_eq!(parse_ids("0,2-3,7\n"), Some(vec![0, 2, 3, 7]));
        for bad in ["", "0-", "5-3", "1-4,3", "0-4294967295"] {
            assert_eq!(parse_ids(bad), None);
        }
    }
}
