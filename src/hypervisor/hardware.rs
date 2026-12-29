//! Typed creation-only settings. No request can supply XML, a path or a command.
mod disk;
mod probe;
use super::{CreateVmRequest, Firmware, HypervisorError, HypervisorResult};
pub use probe::HardwareCapabilities;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HardwareOptions {
    pub cpu_model: String,
    pub sockets: Option<u32>,
    pub cores: Option<u32>,
    pub threads: Option<u32>,
    pub affinity: Vec<u32>,
    pub pins: Vec<u32>,
    pub cpu_shares: Option<u32>,
    pub cpu_percent: Option<u32>,
    pub hotplug_max: Option<u32>,
    pub numa_nodes: Vec<u32>,
    pub nested: bool,
    pub hyperv: bool,
    pub balloon: bool,
    pub hugepages: bool,
    pub secure_boot: bool,
    pub tpm2: bool,
    pub boot_order: String,
    pub boot_menu: bool,
    pub crash_policy: String,
    pub guest_agent: bool,
    pub serial: bool,
    pub disk_bus: String,
    pub disk_cache: String,
    pub discard: bool,
    pub ssd: bool,
    pub disk_iops: Option<u64>,
    pub disk_mib_s: Option<u64>,
    pub io_thread: bool,
    pub disk_queues: Option<u32>,
}

impl Default for HardwareOptions {
    fn default() -> Self {
        Self {
            cpu_model: "host-passthrough".into(),
            sockets: None,
            cores: None,
            threads: None,
            affinity: vec![],
            pins: vec![],
            cpu_shares: None,
            cpu_percent: None,
            hotplug_max: None,
            numa_nodes: vec![],
            nested: false,
            hyperv: false,
            balloon: true,
            hugepages: false,
            secure_boot: false,
            tpm2: false,
            boot_order: "disk".into(),
            boot_menu: false,
            crash_policy: "restart".into(),
            guest_agent: true,
            serial: true,
            disk_bus: "virtio".into(),
            disk_cache: "none".into(),
            discard: true,
            ssd: false,
            disk_iops: None,
            disk_mib_s: None,
            io_thread: false,
            disk_queues: None,
        }
    }
}

fn invalid(reason: &str) -> HypervisorError {
    HypervisorError::InvalidInput(reason.into())
}

fn id_list(ids: &[u32]) -> String {
    ids.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
}

fn subset(ids: &[u32], available: &[u32]) -> bool {
    ids.len() <= available.len()
        && ids
            .iter()
            .enumerate()
            .all(|(i, id)| available.contains(id) && !ids[..i].contains(id))
}

impl HardwareOptions {
    pub fn validate(&self, vm: &CreateVmRequest, caps: &HardwareCapabilities) -> HypervisorResult<()> {
        if !(1..=caps.max_vcpus.min(512)).contains(&vm.vcpus) {
            return Err(invalid("vCPU count exceeds this host's KVM limit"));
        }
        if !caps.cpu_models.contains(&self.cpu_model)
            || self.cpu_model.is_empty()
            || self.cpu_model.len() > 128
            || !self
                .cpu_model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
        {
            return Err(invalid("CPU model is unavailable on this host"));
        }
        match (self.sockets, self.cores, self.threads) {
            (None, None, None) => (),
            (Some(s), Some(c), Some(t))
                if s.checked_mul(c).and_then(|n| n.checked_mul(t)) == Some(vm.vcpus) =>
            {
                ()
            }
            _ => return Err(invalid("sockets × cores × threads must equal the vCPU count")),
        }
        if self.hotplug_max.is_some_and(|max| {
            max <= vm.vcpus
                || max > caps.max_vcpus.min(512)
                || self.sockets.is_some()
                || !self.pins.is_empty()
        }) {
            return Err(invalid(
                "hotplug needs additional CPU slots within host limits and no fixed topology or pins",
            ));
        }
        if !subset(&self.affinity, &caps.online_cpus)
            || (!self.pins.is_empty()
                && (self.pins.len() != vm.vcpus as usize
                    || self.pins.iter().any(|id| {
                        !caps.online_cpus.contains(id)
                            || (!self.affinity.is_empty() && !self.affinity.contains(id))
                    })))
        {
            return Err(invalid(
                "use online host CPUs and one pin per vCPU within the selected affinity",
            ));
        }
        if !subset(&self.numa_nodes, &caps.numa_nodes) {
            return Err(invalid("select distinct online NUMA nodes"));
        }
        if self.cpu_shares.is_some_and(|n| !(2..=262144).contains(&n))
            || self
                .cpu_percent
                .is_some_and(|n| !(1..=vm.vcpus * 100).contains(&n))
        {
            return Err(invalid(
                "CPU shares must be 2–262144 and total CPU limit 1–100% per vCPU",
            ));
        }
        if self.nested
            && (self.cpu_model != "host-passthrough"
                || !matches!(caps.nested_feature.as_deref(), Some("vmx" | "svm")))
        {
            return Err(invalid(
                "nested virtualization requires host-passthrough and nested KVM support",
            ));
        }
        if self.hyperv && !caps.hyperv {
            return Err(invalid("Hyper-V enlightenments are unavailable"));
        }
        if self.hugepages && (vm.memory_mib % 2 != 0 || vm.memory_mib > caps.hugepages_free_mib) {
            return Err(invalid(
                "allocate enough free 2 MiB huge pages and select an even memory size",
            ));
        }
        if !self.balloon && vm.initial_memory_mib.is_some_and(|n| n != vm.memory_mib) {
            return Err(invalid(
                "a reduced initial memory target requires a balloon device",
            ));
        }
        if self.secure_boot
            && !(caps.secure_boot && caps.uefi && vm.firmware == Firmware::Uefi && vm.machine_type == "q35")
        {
            return Err(invalid(
                "Secure Boot requires available signed UEFI firmware and Q35",
            ));
        }
        if self.tpm2 && !(caps.tpm2 && vm.machine_type == "q35") {
            return Err(invalid("TPM 2.0 requires Q35 and an available software TPM"));
        }
        if !self.guest_agent && vm.image.is_preconfigured_appliance() {
            return Err(invalid("this appliance requires the QEMU guest agent channel"));
        }
        if !matches!(self.boot_order.as_str(), "disk" | "cdrom" | "network")
            || !matches!(self.crash_policy.as_str(), "restart" | "destroy" | "preserve")
        {
            return Err(invalid("unknown boot order or crash policy"));
        }
        self.validate_disk(vm, caps)
    }

    pub(super) fn domain_xml(
        &self,
        vm: &CreateVmRequest,
        caps: &HardwareCapabilities,
    ) -> HypervisorResult<String> {
        self.validate(vm, caps)?;
        let mut xml = String::new();
        if self.hugepages {
            xml.push_str(
                "<memoryBacking><hugepages><page size='2048' unit='KiB'/></hugepages></memoryBacking>",
            );
        }
        let cpuset = if self.affinity.is_empty() {
            String::new()
        } else {
            format!(" cpuset='{}'", id_list(&self.affinity))
        };
        let current = if self.hotplug_max.is_some() {
            format!(" current='{}'", vm.vcpus)
        } else {
            String::new()
        };
        xml.push_str(&format!(
            "<vcpu placement='static'{cpuset}{current}>{}</vcpu>",
            self.hotplug_max.unwrap_or(vm.vcpus)
        ));
        if self.io_thread {
            xml.push_str("<iothreads>1</iothreads>");
        }
        let mut tune = String::new();
        if let Some(shares) = self.cpu_shares {
            tune.push_str(&format!("<shares>{shares}</shares>"));
        }
        if let Some(percent) = self.cpu_percent {
            tune.push_str(&format!(
                "<global_period>100000</global_period><global_quota>{}</global_quota>",
                percent * 1000
            ));
        }
        for (i, host) in self.pins.iter().enumerate() {
            tune.push_str(&format!("<vcpupin vcpu='{i}' cpuset='{host}'/>"));
        }
        if !tune.is_empty() {
            xml.push_str(&format!("<cputune>{tune}</cputune>"));
        }
        if !self.numa_nodes.is_empty() {
            xml.push_str(&format!(
                "<numatune><memory mode='strict' nodeset='{}'/></numatune>",
                id_list(&self.numa_nodes)
            ));
        }
        match self.cpu_model.as_str() {
            "host-passthrough" => xml.push_str("<cpu mode='host-passthrough' check='none'>"),
            "host-model" => xml.push_str("<cpu mode='host-model'>"),
            model => xml.push_str(&format!(
                "<cpu mode='custom' match='exact' check='full'><model fallback='forbid'>{model}</model>"
            )),
        }
        if let (Some(s), Some(c), Some(t)) = (self.sockets, self.cores, self.threads) {
            xml.push_str(&format!("<topology sockets='{s}' cores='{c}' threads='{t}'/>"));
        }
        if self.nested {
            let feature = caps
                .nested_feature
                .as_deref()
                .ok_or_else(|| invalid("nested KVM unavailable"))?;
            xml.push_str(&format!("<feature policy='require' name='{feature}'/>"));
        } else {
            xml.push_str("<feature policy='disable' name='vmx'/><feature policy='disable' name='svm'/>");
        }
        xml.push_str("</cpu>");
        Ok(xml)
    }

    pub(super) fn boot_xml(&self) -> String {
        let mut xml = String::new();
        if self.secure_boot {
            xml.push_str("<firmware><feature enabled='yes' name='secure-boot'/><feature enabled='yes' name='enrolled-keys'/></firmware>");
        }
        xml.push_str(match self.boot_order.as_str() {
            "network" => "<boot dev='network'/><boot dev='hd'/><boot dev='cdrom'/>",
            "cdrom" => "<boot dev='cdrom'/><boot dev='hd'/>",
            _ => "<boot dev='hd'/><boot dev='cdrom'/>",
        });
        if self.boot_menu {
            xml.push_str("<bootmenu enable='yes'/>");
        }
        xml
    }

    pub(super) fn features_xml(&self) -> String {
        let mut xml = String::new();
        if self.secure_boot {
            xml.push_str("<smm state='on'/>");
        }
        if self.hyperv {
            xml.push_str("<hyperv><relaxed state='on'/><vapic state='on'/><spinlocks state='on' retries='8191'/></hyperv>");
        }
        xml
    }

    pub(super) fn devices_xml(
        &self,
        path: &str,
        vcpus: u32,
        caps: &HardwareCapabilities,
    ) -> HypervisorResult<String> {
        let mut xml = self.disk_xml(path, vcpus, caps)?;
        if self.serial {
            xml.push_str("<serial type='pty'><target port='0'/></serial><console type='pty'><target type='serial' port='0'/></console>");
        }
        if self.guest_agent {
            xml.push_str(
                "<channel type='unix'><target type='virtio' name='org.qemu.guest_agent.0'/></channel>",
            );
        }
        if self.tpm2 {
            xml.push_str("<tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm>");
        }
        xml.push_str(if self.balloon {
            "<memballoon model='virtio'><stats period='5'/></memballoon>"
        } else {
            "<memballoon model='none'/>"
        });
        Ok(xml)
    }
}

/// Read the inactive definition only. Resize must not redefine or normalize
/// hardware outside the administrator's request, even on imported domains.
pub(super) fn cpu_resize_limit(xml: &str, current: u32, target: u32, active: bool) -> HypervisorResult<u32> {
    use HypervisorError::{Conflict, InvalidResponse};
    let doc = roxmltree::Document::parse(xml)
        .map_err(|_| InvalidResponse("unable to inspect persistent CPU layout".into()))?;
    let domain = doc.root_element();
    let vcpu = domain
        .children()
        .find(|node| node.has_tag_name("vcpu"))
        .ok_or_else(|| InvalidResponse("no vCPU layout reported".into()))?;
    let max = vcpu
        .text()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .ok_or_else(|| InvalidResponse("invalid vCPU maximum".into()))?;
    let configured = vcpu
        .attribute("current")
        .map(str::parse::<u32>)
        .transpose()
        .map_err(|_| InvalidResponse("invalid persistent vCPU count".into()))?
        .unwrap_or(max);
    if current != configured {
        return Err(Conflict(
            "persistent CPU changes pending, shut down and start the VM first".into(),
        ));
    }
    if domain.descendants().any(|n| {
        n.has_tag_name("topology")
            || n.has_tag_name("vcpupin")
            || n.has_tag_name("numa")
            || n.has_tag_name("vcpus")
    }) {
        return Err(Conflict(
            "CPU resize conflicts with a fixed topology, pins or NUMA layout".into(),
        ));
    }
    for node in domain.descendants().filter(|n| n.has_tag_name("driver")) {
        if let Some(raw) = node.attribute("queues") {
            let queues = raw
                .parse::<u32>()
                .map_err(|_| InvalidResponse("invalid queue count".into()))?;
            if target < queues {
                return Err(Conflict(format!(
                    "reduce device queues ({queues}) before reducing vCPUs"
                )));
            }
        }
    }
    if active && (target < current || target > max) {
        return Err(Conflict(
            "shut down before reducing CPUs or exceeding available hotplug slots".into(),
        ));
    }
    Ok(max)
}

pub(super) fn check_windows_disk(xml: &str) -> HypervisorResult<()> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|_| HypervisorError::InvalidResponse("invalid persistent disk layout".into()))?;
    let bus = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name("devices"))
        .and_then(|devices| {
            devices
                .children()
                .find(|n| n.has_tag_name("disk") && n.attribute("device") == Some("disk"))
        })
        .and_then(|d| d.children().find(|n| n.has_tag_name("target")))
        .and_then(|t| t.attribute("bus"));
    if !matches!(bus, Some("sata" | "virtio")) {
        return Err(invalid("unattended Windows requires a SATA or VirtIO boot disk"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> CreateVmRequest {
        serde_json::from_value(serde_json::json!({
            "name":"guest", "vcpus":4, "memory_mib":2048, "disk_gib":20,
            "image":{"kind":"blank"}, "mac_address":"52:54:00:00:01:01"
        }))
        .unwrap()
    }

    #[test]
    fn legacy_job_defaults_and_hardware_are_typed() {
        let req = request();
        assert_eq!(req.hardware, HardwareOptions::default());
        assert!(serde_json::from_str::<HardwareOptions>(r#"{"xml":"unsafe"}"#).is_err());
        let mut caps = HardwareCapabilities::mock();
        let mut opts = HardwareOptions::default();
        opts.cpu_model = "host-model'><unsafe/>".into();
        caps.cpu_models.push(opts.cpu_model.clone());
        assert!(opts.domain_xml(&req, &caps).is_err());
        opts.cpu_model = "host-model".into();
        opts.crash_policy = "restart</on_crash>".into();
        assert!(opts.domain_xml(&req, &caps).is_err());
    }

    #[test]
    fn cpu_layout_matches_online_host_resources() {
        let req = request();
        let caps = HardwareCapabilities::mock();
        let mut opts = HardwareOptions {
            sockets: Some(1),
            cores: Some(2),
            threads: Some(2),
            affinity: vec![0, 1],
            pins: vec![0, 1, 0, 1],
            cpu_percent: Some(250),
            cpu_shares: Some(1024),
            numa_nodes: vec![0],
            hugepages: true,
            nested: true,
            ..Default::default()
        };
        let xml = opts.domain_xml(&req, &caps).unwrap();
        assert!(xml.contains("<topology sockets='1' cores='2' threads='2'/>"));
        assert!(xml.contains("<vcpupin vcpu='3' cpuset='1'/>"));
        assert!(xml.contains("<global_quota>250000</global_quota>"));
        assert!(xml.contains("mode='strict' nodeset='0'"));
        assert!(xml.contains("<feature policy='require' name='vmx'/>"));
        opts.threads = Some(u32::MAX);
        assert!(opts.validate(&req, &caps).is_err());
        opts.threads = Some(2);
        opts.pins[3] = 2;
        assert!(opts.validate(&req, &caps).is_err());
        opts.pins[3] = 1;
        opts.cpu_percent = Some(401);
        assert!(opts.validate(&req, &caps).is_err());
        opts.cpu_percent = None;
        opts.hotplug_max = Some(8);
        assert!(opts.validate(&req, &caps).is_err());
    }

    #[test]
    fn boot_requirements_and_queue_constraints_fail_closed() {
        let mut req = request();
        let mut caps = HardwareCapabilities::mock();
        let opts = HardwareOptions {
            secure_boot: true,
            tpm2: true,
            hyperv: true,
            hotplug_max: Some(8),
            ..Default::default()
        };
        assert!(opts.validate(&req, &caps).is_err());
        req.firmware = Firmware::Uefi;
        let cpu = opts.domain_xml(&req, &caps).unwrap();
        assert!(cpu.contains("current='4'>8</vcpu>"));
        let domain = format!(
            "<domain>{cpu}<features>{}</features><os>{}</os><devices>{}</devices></domain>",
            opts.features_xml(),
            opts.boot_xml(),
            opts.devices_xml("boot&amp;disk", 4, &caps).unwrap()
        );
        assert!(domain.contains("enrolled-keys") && domain.contains("tpm-crb"));
        assert_eq!(cpu_resize_limit(&domain, 4, 6, true).unwrap(), 8);
        assert!(cpu_resize_limit(&domain, 4, 9, true).is_err());
        assert!(cpu_resize_limit(&domain, 4, 2, false).is_err());
        assert!(check_windows_disk(&domain).is_ok());
        assert!(check_windows_disk(&domain.replace("bus='virtio'", "bus='scsi'")).is_err());
        caps.tpm2 = false;
        assert!(opts.validate(&req, &caps).is_err());
    }
}
