use super::*;
use crate::hypervisor::nics::{self, Bridge, InterfaceOptions, InterfaceReport, Model};

pub(super) fn queue_limit() -> u32 {
    std::thread::available_parallelism().map_or(1, |v| v.get().clamp(1, 8) as u32)
}

fn vlan_support(version: &str) -> bool {
    version
        .lines()
        .find(|line| line.to_ascii_lowercase().contains("daemon"))
        .and_then(|line| {
            line.split_whitespace()
                .find_map(|item| item.split('.').next()?.parse::<u32>().ok())
        })
        .is_some_and(|major| major >= 11)
}

impl LibvirtHypervisor {
    async fn apply_port_rate(&self, vm: &str, rate: &PortRate, value: Option<u64>) -> HypervisorResult<()> {
        let (inbound, outbound) = value.map(|v| (v, v)).unwrap_or((rate.inbound, rate.outbound));
        let incoming = format!("{inbound},0,0");
        let outgoing = format!("{outbound},0,0");
        self.virsh(
            "set-port-rate",
            &[
                "domiftune",
                vm,
                &rate.mac,
                "--inbound",
                &incoming,
                "--outbound",
                &outgoing,
                if rate.config { "--config" } else { "--live" },
            ],
        )
        .await?;
        Ok(())
    }

    /// Read every rate before applying anything. Preserve both definitions on
    /// failure, including asymmetric rates and live-only operator changes.
    pub(super) async fn set_port_rates(&self, current: &VmInfo, limit: Option<u64>) -> HypervisorResult<()> {
        let primary = current
            .mac_address
            .as_deref()
            .ok_or_else(|| HypervisorError::InvalidResponse("VM has no primary MAC".into()))?;
        let name = &current.name;
        let config = self
            .virsh("read-port-rates", &["dumpxml", name, "--inactive"])
            .await?;
        let mut plan = port_rates(&config, primary, true)?;
        if current.state.is_active() {
            let live = self.virsh("read-live-port-rates", &["dumpxml", name]).await?;
            let running = port_rates(&live, primary, false)?;
            if plan.len() != running.len()
                || running
                    .iter()
                    .any(|r| !plan.iter().any(|p| p.mac.eq_ignore_ascii_case(&r.mac)))
            {
                return Err(HypervisorError::Conflict(
                    "NIC definitions differ; shut down the VM before changing rates".into(),
                ));
            }
            plan.extend(running);
        }
        let average = limit
            .unwrap_or_default()
            .checked_mul(125)
            .ok_or_else(|| HypervisorError::InvalidInput("port speed is too high".into()))?;
        for (index, rate) in plan.iter().enumerate() {
            if let Err(error) = self.apply_port_rate(name, rate, Some(average)).await {
                let mut incomplete = false;
                for previous in plan[..=index].iter().rev() {
                    incomplete |= self.apply_port_rate(name, previous, None).await.is_err();
                }
                if incomplete {
                    return Err(HypervisorError::Conflict(
                        "port speed update and rollback failed; check live and persistent NIC rates".into(),
                    ));
                }
                return Err(error);
            }
        }
        Ok(())
    }

    async fn is_isolated_network(&self, name: &str) -> bool {
        if !nics::private_name(name) {
            return false;
        }
        let Ok(xml) = self
            .virsh("inspect-private-network", &["net-dumpxml", name])
            .await
        else {
            return false;
        };
        nics::isolated(&xml, name)
    }

    pub(super) async fn discover_interfaces(&self) -> HypervisorResult<InterfaceOptions> {
        let version = self.virsh("interface-version", &["version", "--daemon"]).await?;
        let vlan = vlan_support(&version);
        let mut bridges = Vec::new();
        let mut sysfs = tokio::fs::read_dir("/sys/class/net").await?;
        while let Some(entry) = sysfs.next_entry().await? {
            let name = entry.file_name().to_string_lossy().to_string();
            if validate_bridge_name(&name).is_err()
                || name.starts_with("vxp-")
                || !entry.path().join("bridge").is_dir()
            {
                continue;
            }
            let mtu = tokio::fs::read_to_string(entry.path().join("mtu"))
                .await
                .unwrap_or_default();
            let Ok(mtu) = mtu.trim().parse::<u32>() else {
                continue;
            };
            let filtering = tokio::fs::read_to_string(entry.path().join("bridge/vlan_filtering"))
                .await
                .unwrap_or_default();
            bridges.push(Bridge {
                name,
                mtu,
                vlan: vlan && filtering.trim() == "1",
            });
        }
        bridges.sort_by(|a, b| a.name.cmp(&b.name));
        let mut private_networks = Vec::new();
        let mut models = Vec::new();
        let vhost = Path::new("/dev/vhost-net").exists();
        if vhost {
            models.push(Model::Virtio);
            if self
                .virsh("inspect-filter", &["nwfilter-dumpxml", "clean-traffic"])
                .await
                .is_ok()
            {
                let networks = self
                    .virsh("list-private-networks", &["net-list", "--name"])
                    .await
                    .unwrap_or_default();
                for name in networks
                    .lines()
                    .map(str::trim)
                    .filter(|s| nics::private_name(s))
                    .take(64)
                {
                    if self.is_isolated_network(name).await {
                        private_networks.push(name.to_owned());
                    }
                }
            }
        }
        if let Some(program) = find_binary("qemu-system-x86_64") {
            let mut command = Command::new(program);
            command
                .args(["-no-user-config", "-nodefaults", "-device", "help"])
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            if let Ok(out) = run_command(command, "probe-network-models", Duration::from_secs(5)).await {
                for model in [Model::E1000e, Model::Rtl8139] {
                    let token = format!("\"{}\"", model.name());
                    if out.success && (out.stdout.contains(&token) || out.stderr.contains(&token)) {
                        models.push(model);
                    }
                }
            }
        }
        Ok(InterfaceOptions {
            bridges,
            models,
            private_networks,
            max_queues: queue_limit(),
            simulated: false,
        })
    }

    pub(super) async fn interface_report(&self, name: &str) -> HypervisorResult<InterfaceReport> {
        validate_vm_name(name)?;
        let state = self.virsh("interface-state", &["domstate", name]).await?;
        let active = VmPowerState::from(state.trim()).is_active();
        let xml = self.virsh("interface-details", &["dumpxml", name]).await?;
        let stats = if active {
            parse_equals_values(
                &self
                    .virsh("interface-counters", &["domstats", "--interface", name])
                    .await?,
            )
        } else {
            HashMap::new()
        };
        Ok(InterfaceReport {
            interfaces: nics::parse(&xml, &stats, active)?,
            active,
            simulated: false,
        })
    }

    pub(super) async fn check_private_start(&self, name: &str) -> HypervisorResult<()> {
        let xml = self
            .virsh("inspect-private-interfaces", &["dumpxml", name, "--inactive"])
            .await?;
        if !xml.contains("ua-vexa-private-") {
            return Ok(());
        }
        for nic in nics::parse(&xml, &HashMap::new(), false)?
            .into_iter()
            .filter(|i| i.managed_private)
        {
            if nic.private_address.is_none()
                || !self
                    .is_isolated_network(nic.source.as_deref().unwrap_or(""))
                    .await
            {
                return Err(HypervisorError::Conflict(
                    "private NIC has no protected, isolated network".into(),
                ));
            }
        }
        Ok(())
    }

    /// Disable all Vexa-owned ports even when one command fails. Keep the
    /// first failure so quota reconciliation can retry the incomplete change.
    pub(super) async fn set_managed_links(&self, current: &VmInfo, enabled: bool) -> HypervisorResult<()> {
        let name = &current.name;
        let primary = current
            .mac_address
            .as_deref()
            .ok_or_else(|| HypervisorError::InvalidResponse("VM has no network interface MAC".into()))?;
        super::super::validate_mac_address(primary)?;
        let link = if enabled { "up" } else { "down" };
        let mut failure = None;
        for config in [true, false] {
            if !config && !current.state.is_active() {
                continue;
            }
            let mut macs = vec![primary.to_owned()];
            let mut args = vec!["dumpxml", name.as_str()];
            if config {
                args.push("--inactive");
            }
            match self
                .virsh("inspect-network-links", &args)
                .await
                .and_then(|xml| nics::parse(&xml, &HashMap::new(), !config))
            {
                Ok(interfaces) => {
                    for nic in interfaces.into_iter().filter(|i| i.managed_private) {
                        if super::super::validate_mac_address(&nic.mac).is_ok() {
                            macs.push(nic.mac);
                        } else {
                            failure.get_or_insert(HypervisorError::InvalidResponse(
                                "invalid private NIC MAC".into(),
                            ));
                        }
                    }
                }
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
            if enabled && failure.is_some() {
                break;
            }
            for mac in macs {
                let mut args = vec!["domif-setlink", name.as_str(), &mac, link];
                if config {
                    args.push("--config");
                }
                if let Err(e) = self.virsh("set-network-link", &args).await {
                    failure.get_or_insert(e);
                }
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(())
    }
}

#[derive(Debug)]
struct PortRate {
    mac: String,
    config: bool,
    inbound: u64,
    outbound: u64,
}

fn port_rates(xml: &str, primary: &str, config: bool) -> HypervisorResult<Vec<PortRate>> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|_| HypervisorError::InvalidResponse("invalid port XML".into()))?;
    let mut result = Vec::new();
    for nic in doc
        .root_element()
        .children()
        .filter(|c| c.has_tag_name("devices"))
        .flat_map(|c| c.children())
        .filter(|c| c.has_tag_name("interface"))
    {
        let mac = nic
            .children()
            .find(|n| n.has_tag_name("mac"))
            .and_then(|n| n.attribute("address"))
            .unwrap_or_default();
        let private = nic.children().any(|n| {
            n.has_tag_name("alias")
                && n.attribute("name")
                    .is_some_and(|name| name.starts_with("ua-vexa-private-"))
        });
        if !private && !mac.eq_ignore_ascii_case(primary) {
            continue;
        }
        super::super::validate_mac_address(mac)?;
        let mut rate = PortRate {
            mac: mac.into(),
            config,
            inbound: 0,
            outbound: 0,
        };
        for side in nic
            .children()
            .filter(|n| n.has_tag_name("bandwidth"))
            .flat_map(|n| n.children())
            .filter(|n| n.is_element())
        {
            if side.attributes().any(|a| a.name() != "average")
                || !(side.has_tag_name("inbound") || side.has_tag_name("outbound"))
            {
                return Err(HypervisorError::Conflict(
                    "a custom traffic policy is present; retain its rates or manage them in libvirt".into(),
                ));
            }
            let value = side
                .attribute("average")
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| HypervisorError::InvalidResponse("unreadable port limit".into()))?;
            if side.has_tag_name("inbound") {
                rate.inbound = value;
            } else {
                rate.outbound = value;
            }
        }
        result.push(rate);
    }
    if !result.iter().any(|r| r.mac.eq_ignore_ascii_case(primary)) {
        return Err(HypervisorError::Conflict("primary interface is missing".into()));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rates_preserve_asymmetry_and_exclude_unmanaged_adapters() {
        let xml = "<domain><devices>
            <interface><mac address='52:54:00:aa:bb:01'/><bandwidth><inbound average='1250'/><outbound average='500'/></bandwidth></interface>
            <interface><mac address='52:54:00:aa:bb:02'/></interface>
            <interface><mac address='52:54:00:aa:bb:03'/><alias name='ua-vexa-private-0'/></interface>
            </devices></domain>";
        let primary = "52:54:00:aa:bb:01";
        let plan = port_rates(xml, primary, true).unwrap();
        assert_eq!(plan.len(), 2);
        assert_eq!((plan[0].inbound, plan[0].outbound), (1250, 500));
        assert_eq!(plan[1].mac, "52:54:00:aa:bb:03");
        assert!(port_rates(
            &xml.replace("average='500'", "average='500' peak='600'"),
            primary,
            true
        )
        .is_err());
    }
    #[test]
    fn requires_modern_daemon_for_linux_bridge_vlan() {
        assert!(vlan_support("Running against daemon: 11.0.0"));
        assert!(!vlan_support(
            "Compiled against library: libvirt 12.0.0\nRunning against daemon: 10.0.0"
        ));
    }
}
