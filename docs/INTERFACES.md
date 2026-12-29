# Network adapters

Use **Create VM → Network** for adapter settings. Select a bridge, or keep the
node default for normal bridged or provider-routed provisioning. The API
generates a MAC when it is omitted. A supplied address must be a unique,
non-zero unicast MAC. Vexa assigns host TAP names and routed network plans.

Use inventory IP addresses to configure static IPv4 and IPv6 on the primary
adapter. The Linux cloud-init seed uses the gateway and prefix from each
assigned address and requests DHCP for an unassigned family. Set DNS on the
VM or use the node defaults. Manual installers require in-guest configuration.
Provider-routed public IPv4 /32 guests retain their dedicated transit route.

## Discovery and creation

`GET /api/v1/network/interface-options` requires `network:read`. It returns
detected Linux bridges, their MTU and VLAN capability, available adapter
models, the host queue ceiling and eligible private networks. Mock results
are marked `simulated`. Use `POST /api/v1/vms` with `vms:create` and
`vms:network:write` for advanced settings. The following fields form a
fragment of the normal creation body. Replace names and addresses with
assignments available on the node.

```json
{
  "bridge": "br0",
  "autostart": false,
  "network_limit_mbps": 1000,
  "interfaces": {
    "model": "virtio",
    "queues": 2,
    "mtu": 1500,
    "download_mbps": 500,
    "upload_mbps": 100,
    "private": [{"network": "vexa-private-storage", "address": "10.40.0.2"}]
  }
}
```

* VirtIO is the default. Automatic queues follow the vCPU count, capped at
  eight and the host's available logical CPUs. A manual count must be
  positive and within both limits. E1000E and RTL8139 are offered when
  reported by QEMU. They do not take a queue count.
* MTU overrides range from 1280 to the smaller of 9000 and the selected
  bridge MTU. A VLAN access tag (`vlan`, 1–4094) requires libvirt 11 or
  newer and a Linux bridge with VLAN filtering already enabled. The panel
  does not reconfigure the host switch or uplink. Configure matching guest
  MTU and verify the switch permits the assigned VLAN.
* Each port inherits the VM speed setting unless a directional limit is
  supplied. A directional rate is a positive integer in Mbit/s, capped at
  1,000,000 and the configured VM port speed. The speed applies per adapter.
  Traffic quota and usage combine all ports and both directions.
* Hardware layout, VLAN and MTU are creation settings. A VM power cycle
  applies later automatic queue changes. Only NICs explicitly marked for
  automatic queues are reconciled. Unmarked libvirt XML and manual queues
  are preserved. Reducing vCPUs below an existing device queue count is refused.
* A changed port speed on the resource form replaces both directional rates
  on all Vexa-managed interfaces. The backend first inspects live and
  persistent settings and attempts to restore them if an update fails.
  A custom libvirt policy with extra shaping attributes requires separate
  operator review. Unrelated edits preserve directional limits.

## Isolated private networks

An operator may preconfigure an isolated libvirt network on the node for
east-west traffic. Use a dedicated network name starting with
`vexa-private-` and bridge name starting with `vxp-`. The bridge must have no
host IP, DHCP service, forwarding mode or external port. Never attach an
uplink or a manually managed guest to these bridges. An example definition is

```xml
<network>
  <name>vexa-private-storage</name>
  <bridge name="vxp-storage" stp="on" delay="0"/>
</network>
```

Activate the network before provisioning. Vexa discovers up to 64 matching
active networks and requires libvirt's `clean-traffic` filter, vhost-net and
the host nftables policy. Leave **Start with the node** off for these VMs so
Vexa installs firewall rules before startup. Up to three additional private
VirtIO interfaces are allowed, each on a distinct network. Each needs a
distinct RFC 1918 IPv4 address. Configure the reserved address and the agreed
subnet prefix inside the guest, without a default gateway. Secondary adapters
are IPv4-only and do not use DHCP. A static reservation is released when its
VM record is removed.

Each private TAP gets source MAC, IPv4 and ARP checks, destination checks,
peer isolation and host input/output drops. The same VM firewall, DDoS and
quota chains cover private and public traffic. Vexa also disconnects managed
links when a finite quota is exhausted. Existing imported secondary NICs
remain operator-managed. Review their isolation before use. See
[Network security](NETWORK-SECURITY.md) for node ownership and BCP38 policy.

## Diagnostics

Open **VM → Network** or use `GET /api/v1/vms/{id}/interfaces` with
`vms:read`. Refresh to see target, MAC, network, link state, model,
queue count, VLAN, MTU, rates, cumulative RX/TX bytes, drops and errors.
Unavailable counters are null. A link reported up confirms the virtual
link state only. Check the guest address, routes and DNS for end-to-end
connectivity. For an unavailable isolated adapter, check the active network
XML, filter, bridge name and firewall apply status before retrying startup.
If rate rollback reports an error, compare the active and inactive domain
bandwidth definitions before changing limits again.
