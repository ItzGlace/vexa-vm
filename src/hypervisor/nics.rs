//! NIC requests contain only declarative settings. Host-owned TAP identities,
//! libvirt filters and private NIC MACs are always generated on the server.
use std::{collections::HashMap, net::Ipv4Addr};

use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{validate_bridge_name, validate_mac_address, CreateVmRequest, HypervisorError, HypervisorResult};
use crate::{
    db::Database,
    error::{AppError, AppResult},
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Model {
    #[default]
    Virtio,
    E1000e,
    Rtl8139,
}

impl Model {
    pub fn name(self) -> &'static str {
        match self {
            Self::Virtio => "virtio",
            Self::E1000e => "e1000e",
            Self::Rtl8139 => "rtl8139",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkOptions {
    pub model: Model,
    pub queues: Option<u32>,
    pub vlan: Option<u16>,
    pub mtu: Option<u32>,
    pub download_mbps: Option<u64>,
    pub upload_mbps: Option<u64>,
    pub private: Vec<PrivateInterface>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateInterface {
    pub network: String,
    pub address: Ipv4Addr,
}

#[derive(Clone, Debug)]
pub struct PrivateBinding {
    pub network: String,
    pub address: Ipv4Addr,
    pub mac: String,
    pub target: String,
}

pub fn private_bindings(db: &Database, vm_id: &str) -> AppResult<Vec<PrivateBinding>> {
    db.with_connection(|conn| {
        let mut stmt = conn.prepare(
            "SELECT network,address,mac,target FROM vm_private_interfaces WHERE vm_id=?1 ORDER BY network",
        )?;
        let mut rows = stmt.query([vm_id])?;
        let mut bindings = Vec::new();
        while let Some(row) = rows.next()? {
            let address = row
                .get::<_, String>(1)?
                .parse::<Ipv4Addr>()
                .map_err(|_| AppError::Configuration("invalid private NIC address".into()))?;
            if !address.is_private() {
                return Err(AppError::Configuration("non-private NIC address".into()));
            }
            bindings.push(PrivateBinding {
                network: row.get(0)?,
                address,
                mac: row.get(2)?,
                target: row.get(3)?,
            });
        }
        Ok(bindings)
    })
}

pub fn bindings(request: &CreateVmRequest) -> Vec<PrivateBinding> {
    request
        .interfaces
        .private
        .iter()
        .map(|nic| {
            let digest = Sha256::digest(format!(
                "vexa-private:{}:{}",
                request.mac_address.to_ascii_lowercase(),
                nic.network
            ));
            let mac = format!(
                "02:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                digest[0], digest[1], digest[2], digest[3], digest[4]
            );
            PrivateBinding {
                network: nic.network.clone(),
                address: nic.address,
                target: format!("vp{}", mac.replace(':', "")),
                mac,
            }
        })
        .collect()
}

fn invalid(message: &str) -> HypervisorError {
    HypervisorError::InvalidInput(message.into())
}

pub fn private_name(name: &str) -> bool {
    name.starts_with("vexa-private-")
        && name.len() > 13
        && name.len() <= 63
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

pub fn validate(request: &CreateVmRequest) -> HypervisorResult<()> {
    let opts = &request.interfaces;
    let mac = &request.mac_address;
    validate_mac_address(mac)?;
    if mac == "00:00:00:00:00:00" || u8::from_str_radix(&mac[..2], 16).map_or(true, |octet| octet & 1 != 0) {
        return Err(invalid("MAC address must be non-zero unicast"));
    }
    if request.bridge.as_deref().is_some_and(|s| s.starts_with("vxp-")) {
        return Err(invalid("private bridges require an isolated secondary interface"));
    }
    if opts
        .queues
        .is_some_and(|q| opts.model != Model::Virtio || q == 0 || q > request.vcpus.min(8))
    {
        return Err(invalid("VirtIO queues must be between one and min(vCPUs, 8)"));
    }
    if opts.mtu.is_some_and(|v| !(1280..=9000).contains(&v))
        || opts.vlan.is_some_and(|v| !(1..=4094).contains(&v))
    {
        return Err(invalid("use an MTU of 1280–9000 and VLAN ID of 1–4094"));
    }
    if request.tap_name.is_some() && (opts.vlan.is_some() || opts.mtu.is_some()) {
        return Err(invalid("MTU and VLAN overrides require an existing Linux bridge"));
    }
    for rate in [opts.download_mbps, opts.upload_mbps].into_iter().flatten() {
        if !(1..=1_000_000).contains(&rate) || request.network_limit_mbps.is_some_and(|limit| rate > limit) {
            return Err(invalid(
                "directional limit must be 1–1000000 Mbps and within the VM port limit",
            ));
        }
    }
    if opts.private.len() > 3 || (!opts.private.is_empty() && request.autostart) {
        return Err(invalid(
            "up to three isolated private NICs are supported with libvirt autostart disabled",
        ));
    }
    for (i, nic) in opts.private.iter().enumerate() {
        if !private_name(&nic.network)
            || !nic.address.is_private()
            || opts.private[..i]
                .iter()
                .any(|other| other.network == nic.network || other.address == nic.address)
        {
            return Err(invalid(
                "private NICs require distinct isolated networks and unique RFC 1918 addresses",
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct Bridge {
    pub name: String,
    pub mtu: u32,
    pub vlan: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct InterfaceOptions {
    pub bridges: Vec<Bridge>,
    pub models: Vec<Model>,
    pub private_networks: Vec<String>,
    pub max_queues: u32,
    pub simulated: bool,
}

impl InterfaceOptions {
    pub fn check(&self, req: &CreateVmRequest) -> HypervisorResult<()> {
        let opts = &req.interfaces;
        if !self.models.contains(&opts.model) || opts.queues.is_some_and(|q| q > self.max_queues) {
            return Err(invalid(
                "this NIC model or queue count is unavailable on this host",
            ));
        }
        if opts.vlan.is_some() || opts.mtu.is_some() {
            let bridge = self
                .bridges
                .iter()
                .find(|b| Some(&b.name) == req.bridge.as_ref())
                .ok_or_else(|| invalid("select a detected bridge for MTU or VLAN overrides"))?;
            if (opts.vlan.is_some() && !bridge.vlan) || opts.mtu.is_some_and(|m| m > bridge.mtu) {
                return Err(invalid("selected bridge cannot support that MTU or VLAN"));
            }
        }
        if opts
            .private
            .iter()
            .any(|n| !self.private_networks.contains(&n.network))
        {
            return Err(invalid(
                "private network is not active, isolated or protected by clean-traffic",
            ));
        }
        Ok(())
    }

    pub fn mock() -> Self {
        Self {
            simulated: true,
            models: vec![Model::Virtio, Model::E1000e, Model::Rtl8139],
            private_networks: vec!["vexa-private-test".into(), "vexa-private-lab".into()],
            max_queues: 8,
            bridges: vec![Bridge {
                name: "vexa-mock".into(),
                mtu: 9000,
                vlan: true,
            }],
        }
    }
}

pub fn isolated(xml: &str, name: &str) -> bool {
    let Ok(doc) = Document::parse(xml) else {
        return false;
    };
    let root = doc.root_element();
    root.has_tag_name("network")
        && private_name(name)
        && child(root, "name").and_then(|n| n.text()) == Some(name)
        && child(root, "bridge")
            .and_then(|b| b.attribute("name"))
            .is_some_and(|b| b.starts_with("vxp-") && validate_bridge_name(b).is_ok())
        && root.children().filter(Node::is_element).all(|n| {
            matches!(
                n.tag_name().name(),
                "name" | "uuid" | "bridge" | "mac" | "mtu" | "title" | "description"
            )
        })
}

fn child<'a, 'input>(n: Node<'a, 'input>, tag: &str) -> Option<Node<'a, 'input>> {
    n.children().find(|c| c.has_tag_name(tag))
}

pub fn interfaces_xml(
    request: &CreateVmRequest,
    default_bridge: &str,
    primary_target: &str,
    max_queues: u32,
) -> HypervisorResult<String> {
    validate(request)?;
    let opts = &request.interfaces;
    let mac = request.mac_address.to_ascii_lowercase();
    validate_bridge_name(primary_target)?;
    let (kind, source) = if let Some(tap) = request.tap_name.as_deref() {
        validate_bridge_name(tap)?;
        ("ethernet", format!("<target dev='{tap}' managed='no'/>"))
    } else {
        let bridge = request.bridge.as_deref().unwrap_or(default_bridge);
        validate_bridge_name(bridge)?;
        (
            "bridge",
            format!("<source bridge='{bridge}'/><target dev='{primary_target}'/>"),
        )
    };
    let mut result = format!(
        "<interface type='{kind}'><mac address='{mac}'/>{source}<model type='{}'/>",
        opts.model.name()
    );
    let automatic = request.vcpus.clamp(1, max_queues.clamp(1, 8));
    if opts.model == Model::Virtio {
        result.push_str(&format!(
            "<driver name='vhost' queues='{}'/>",
            opts.queues.unwrap_or(automatic)
        ));
        if opts.queues.is_none() {
            result.push_str("<alias name='ua-vexa-auto'/>");
        }
    }
    if let Some(mtu) = opts.mtu {
        result.push_str(&format!("<mtu size='{mtu}'/>"));
    }
    if let Some(tag) = opts.vlan {
        result.push_str(&format!("<vlan><tag id='{tag}'/></vlan>"));
    }
    let bandwidth = bandwidth_xml(
        opts.download_mbps.or(request.network_limit_mbps),
        opts.upload_mbps.or(request.network_limit_mbps),
    );
    result.push_str(&bandwidth);
    result.push_str("</interface>");
    for (i, binding) in bindings(request).iter().enumerate() {
        result.push_str(&format!(
            "<interface type='network'><mac address='{}'/><source network='{}'/><target dev='{}'/>\
            <model type='virtio'/><driver name='vhost' queues='{automatic}'/><alias name='ua-vexa-private-{i}'/>\
            <filterref filter='clean-traffic'><parameter name='IP' value='{}'/></filterref>{bandwidth}</interface>",
            binding.mac,binding.network,binding.target,binding.address));
    }
    Ok(result)
}

// libvirt defines inbound from the guest's perspective, in KiB/s. Keep
// Vexa's established 125 units/Mbps mapping for existing port limits.
fn bandwidth_xml(download: Option<u64>, upload: Option<u64>) -> String {
    if download.is_none() && upload.is_none() {
        return String::new();
    }
    let mut xml = String::from("<bandwidth>");
    for (name, rate) in [("inbound", download), ("outbound", upload)] {
        if let Some(rate) = rate {
            xml.push_str(&format!("<{name} average='{}'/>", rate.saturating_mul(125)));
        }
    }
    xml.push_str("</bandwidth>");
    xml
}

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceReport {
    pub interfaces: Vec<Interface>,
    pub active: bool,
    pub simulated: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Interface {
    pub mac: String,
    pub model: String,
    pub source: Option<String>,
    pub target: Option<String>,
    pub link_up: Option<bool>,
    pub mtu: Option<u32>,
    pub vlan: Option<u16>,
    pub queues: Option<u32>,
    pub download_mbps: Option<u64>,
    pub upload_mbps: Option<u64>,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub rx_errors: Option<u64>,
    pub tx_errors: Option<u64>,
    pub rx_drops: Option<u64>,
    pub tx_drops: Option<u64>,
    pub private_address: Option<Ipv4Addr>,
    #[serde(skip)]
    pub managed_private: bool,
}

pub fn parse(xml: &str, stats: &HashMap<String, String>, active: bool) -> HypervisorResult<Vec<Interface>> {
    let doc = Document::parse(xml)
        .map_err(|_| HypervisorError::InvalidResponse("invalid libvirt NIC XML".into()))?;
    let mut interfaces = Vec::new();
    for nic in doc
        .root_element()
        .children()
        .filter(|e| e.has_tag_name("devices"))
        .flat_map(|d| d.children())
        .filter(|n| n.has_tag_name("interface"))
    {
        let target = child(nic, "target")
            .and_then(|c| c.attribute("dev"))
            .map(String::from);
        let mac = child(nic, "mac")
            .and_then(|c| c.attribute("address"))
            .unwrap_or_default()
            .to_owned();
        let source =
            child(nic, "source").and_then(|e| e.attribute("network").or_else(|| e.attribute("bridge")));
        let managed_private = child(nic, "alias")
            .and_then(|a| a.attribute("name"))
            .is_some_and(|a| a.starts_with("ua-vexa-private-"));
        let prefix = target.as_ref().and_then(|target| {
            stats.iter().find_map(|(key, v)| {
                if key.starts_with("net.") && v == target {
                    key.strip_suffix(".name")
                } else {
                    None
                }
            })
        });
        let counter = |key: &str| stats.get(&format!("{}.{key}", prefix?))?.parse().ok();
        let rate = |name: &str| {
            child(child(nic, "bandwidth")?, name)?
                .attribute("average")?
                .parse::<u64>()
                .ok()
                .map(|n| n / 125)
        };
        interfaces.push(Interface {
            mac,
            model: child(nic, "model")
                .and_then(|m| m.attribute("type"))
                .unwrap_or("unknown")
                .to_owned(),
            source: source.map(String::from),
            target,
            link_up: active.then(|| child(nic, "link").and_then(|l| l.attribute("state")) != Some("down")),
            mtu: child(nic, "mtu").and_then(|m| m.attribute("size")?.parse().ok()),
            vlan: child(nic, "vlan").and_then(|v| child(v, "tag")?.attribute("id")?.parse().ok()),
            queues: child(nic, "driver").and_then(|m| m.attribute("queues")?.parse().ok()),
            download_mbps: rate("inbound"),
            upload_mbps: rate("outbound"),
            private_address: child(nic, "filterref").and_then(|f| {
                f.children()
                    .find(|p| p.has_tag_name("parameter") && p.attribute("name") == Some("IP"))?
                    .attribute("value")?
                    .parse()
                    .ok()
            }),
            rx_bytes: counter("rx.bytes"),
            tx_bytes: counter("tx.bytes"),
            rx_errors: counter("rx.errs"),
            tx_errors: counter("tx.errs"),
            rx_drops: counter("rx.drop"),
            tx_drops: counter("tx.drop"),
            managed_private,
        });
    }
    Ok(interfaces)
}
