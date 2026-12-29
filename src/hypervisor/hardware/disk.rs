//! Disk settings apply only when defining a new domain. Reinstall and resize
//! keep using the existing primary disk, including its bus and I/O limits.

use super::{HardwareCapabilities, HardwareOptions};
use crate::hypervisor::{CreateVmRequest, HypervisorError, HypervisorResult};

const MIB: u64 = 1024 * 1024;

impl HardwareOptions {
    pub(super) fn validate_disk(
        &self,
        request: &CreateVmRequest,
        caps: &HardwareCapabilities,
    ) -> HypervisorResult<()> {
        // The bundled Windows answer disk injects viostor, not vioscsi.
        if self.disk_bus == "scsi" && request.image.is_unattended_windows() {
            return Err(HypervisorError::InvalidInput(
                "unattended Windows requires a VirtIO or SATA disk".into(),
            ));
        }
        self.validate_disk_options(request.vcpus, caps)
    }

    fn validate_disk_options(&self, vcpus: u32, caps: &HardwareCapabilities) -> HypervisorResult<()> {
        use HypervisorError::InvalidInput;

        if !matches!(self.disk_bus.as_str(), "virtio" | "sata" | "scsi") {
            return Err(InvalidInput("disk bus must be virtio, sata or scsi".into()));
        }
        if !matches!(
            self.disk_cache.as_str(),
            "none" | "directsync" | "writethrough" | "writeback"
        ) {
            return Err(InvalidInput(
                "disk cache must be none, directsync, writethrough or writeback".into(),
            ));
        }
        if self.ssd && (self.disk_bus == "virtio" || !caps.ssd) {
            return Err(InvalidInput(
                "SSD emulation requires SATA or SCSI and libvirt 7.3 or later".into(),
            ));
        }
        if self.io_thread && (self.disk_bus != "virtio" || !caps.iothreads) {
            return Err(InvalidInput(
                "dedicated disk I/O requires a VirtIO disk and host IOThread support".into(),
            ));
        }
        if let Some(queues) = self.disk_queues {
            if self.disk_bus != "virtio" || !caps.disk_multiqueue || caps.max_disk_queues == 0 {
                return Err(InvalidInput(
                    "disk queues require a VirtIO disk and host multiqueue support".into(),
                ));
            }
            let max = vcpus.min(caps.max_disk_queues);
            if !(1..=max).contains(&queues) {
                return Err(InvalidInput(format!(
                    "disk queue count must be between 1 and {max}"
                )));
            }
        }
        if self
            .disk_iops
            .is_some_and(|value| !(1..=10_000_000).contains(&value))
        {
            return Err(InvalidInput(
                "disk IOPS limit must be between 1 and 10000000".into(),
            ));
        }
        if self
            .disk_mib_s
            .is_some_and(|value| !(1..=1_048_576).contains(&value))
        {
            return Err(InvalidInput(
                "disk speed limit must be between 1 and 1048576 MiB/s".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn disk_xml(
        &self,
        escaped_path: &str,
        vcpus: u32,
        caps: &HardwareCapabilities,
    ) -> HypervisorResult<String> {
        self.validate_disk_options(vcpus, caps)?;
        // SATA and SCSI share the sd* naming convention. Reserve sdb through
        // sdd for the installer, provisioning seed and VirtIO driver media.
        let virtio = self.disk_bus == "virtio";
        let target = if virtio { "vda" } else { "sda" };
        // Linux native AIO needs direct I/O. Buffered modes use the worker pool.
        let io = match self.disk_cache.as_str() {
            "none" | "directsync" => "native",
            _ => "threads",
        };
        let discard = if self.discard { "unmap" } else { "ignore" };
        let rotation = if self.ssd { " rotation_rate='1'" } else { "" };
        let thread = if self.io_thread { " iothread='1'" } else { "" };
        let queues = if virtio && caps.disk_multiqueue && caps.max_disk_queues > 0 {
            let count = self
                .disk_queues
                .unwrap_or_else(|| vcpus.min(caps.max_disk_queues).min(8));
            format!(" queues='{count}'")
        } else {
            String::new()
        };
        let mut limits = String::new();
        if let Some(iops) = self.disk_iops {
            limits.push_str(&format!("<total_iops_sec>{iops}</total_iops_sec>"));
        }
        if let Some(mib_s) = self.disk_mib_s {
            let bytes = mib_s * MIB;
            limits.push_str(&format!("<total_bytes_sec>{bytes}</total_bytes_sec>"));
        }
        if !limits.is_empty() {
            limits = format!("<iotune>{limits}</iotune>");
        }
        Ok(format!(
            "<controller type='scsi' model='virtio-scsi'/>\
             <disk type='file' device='disk'>\
               <driver name='qemu' type='qcow2' cache='{cache}' io='{io}' discard='{discard}'{thread}{queues}/>\
               <source file='{escaped_path}'/><target dev='{target}' bus='{bus}'{rotation}/>{limits}\
             </disk>",
            cache = self.disk_cache,
            bus = self.disk_bus,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn supported() -> HardwareCapabilities {
        HardwareCapabilities {
            max_disk_queues: 16,
            disk_multiqueue: true,
            ssd: true,
            iothreads: true,
            ..HardwareCapabilities::default()
        }
    }

    #[test]
    fn virtio_queues_obey_guest_and_host_limits_and_auto_ceiling() {
        let mut hardware = HardwareOptions::default();
        let mut caps = supported();
        let xml = hardware.disk_xml("a&amp;b", 32, &caps).unwrap();
        assert!(xml.contains("queues='8'"));
        assert!(xml.contains("file='a&amp;b'"));
        assert!(xml.contains("dev='vda' bus='virtio'"));
        assert!(xml.contains("cache='none' io='native' discard='unmap'"));
        assert!(!xml.contains("<iotune>"));
        assert!(hardware.disk_xml("x", 2, &caps).unwrap().contains("queues='2'"));
        caps.max_disk_queues = 3;
        assert!(hardware.disk_xml("x", 8, &caps).unwrap().contains("queues='3'"));
        hardware.disk_queues = Some(3);
        assert!(hardware.disk_xml("x", 2, &caps).is_err());
        assert!(hardware.disk_xml("x", 4, &caps).unwrap().contains("queues='3'"));
        hardware.disk_queues = Some(4);
        assert!(hardware.disk_xml("x", 4, &caps).is_err());
        hardware.disk_queues = Some(0);
        assert!(hardware.disk_xml("x", 4, &caps).is_err());
        caps.disk_multiqueue = false;
        hardware.disk_queues = Some(1);
        assert!(hardware.disk_xml("x", 4, &caps).is_err());
        hardware.disk_queues = None;
        assert!(!hardware.disk_xml("x", 4, &caps).unwrap().contains("queues="));
    }

    #[test]
    fn buffered_cache_and_throttle_units_match_libvirt() {
        let mut hardware = HardwareOptions {
            disk_cache: "writeback".into(),
            discard: false,
            disk_iops: Some(2000),
            disk_mib_s: Some(64),
            io_thread: true,
            ..HardwareOptions::default()
        };
        let mut caps = supported();
        let xml = hardware.disk_xml("x", 4, &caps).unwrap();
        assert!(xml.contains("io='threads' discard='ignore' iothread='1'"));
        assert!(xml.contains("<total_iops_sec>2000</total_iops_sec>"));
        assert!(xml.contains("<total_bytes_sec>67108864</total_bytes_sec>"));
        caps.iothreads = false;
        assert!(hardware.disk_xml("x", 4, &caps).is_err());
        hardware.io_thread = false;
        hardware.disk_mib_s = Some(u64::MAX);
        assert!(hardware.disk_xml("x", 4, &caps).is_err());
        hardware.disk_mib_s = None;
        hardware.disk_iops = Some(0);
        assert!(hardware.disk_xml("x", 4, &caps).is_err());
    }

    #[test]
    fn sata_and_scsi_reserve_install_targets_and_reject_virtio_only_options() {
        let mut caps = supported();
        let mut hardware = HardwareOptions {
            ssd: true,
            ..HardwareOptions::default()
        };
        assert!(hardware.disk_xml("x", 4, &caps).is_err());
        for bus in ["sata", "scsi"] {
            hardware.disk_bus = bus.to_owned();
            let xml = hardware.disk_xml("x", 4, &caps).unwrap();
            assert!(xml.contains(&format!("dev='sda' bus='{bus}' rotation_rate='1'")));
            assert!(!xml.contains("queues="));
            hardware.disk_queues = Some(1);
            assert!(hardware.disk_xml("x", 4, &caps).is_err());
            hardware.disk_queues = None;
            hardware.io_thread = true;
            assert!(hardware.disk_xml("x", 4, &caps).is_err());
            hardware.io_thread = false;
        }
        caps.ssd = false;
        assert!(hardware.disk_xml("x", 4, &caps).is_err());
    }

    #[test]
    fn disk_xml_rejects_injected_attributes_and_unsafe_caching() {
        let mut hardware = HardwareOptions::default();
        hardware.disk_bus = "virtio'/><source file='/etc/passwd".into();
        assert!(hardware.disk_xml("x", 4, &supported()).is_err());
        hardware.disk_bus = "virtio".into();
        for cache in ["unsafe", "none' io='threads"] {
            hardware.disk_cache = cache.into();
            assert!(hardware.disk_xml("x", 4, &supported()).is_err());
        }
    }
}
