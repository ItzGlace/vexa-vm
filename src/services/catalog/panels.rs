//! Vendor-controlled hosting products stay visible even when their installers
//! require secrets, ownership checks or a hand-off to a browser.
use super::{Field, Manifest};

const PANEL: Manifest = Manifest {
    id: "",
    name: "",
    description: "",
    category: "Control panels",
    version: "Vendor release",
    license: "",
    source: "",
    access: "",
    status: "",
    min_vcpus: 1,
    min_memory_mib: 1024,
    min_disk_gib: 10,
    ports: &[],
    oses: &["debian", "ubuntu"],
    fields: &[],
    installable: false,
    control_panel: true,
    retry_safe: false,
};

pub(super) const ENTRIES: &[Manifest] = &[
    Manifest {
        id: "imonitor",
        name: "iMonitor",
        category: "Monitoring",
        description: "Monitor service availability and guest resources from a private English or Persian dashboard.",
        version: "2.2.0",
        license: "Source-Available Use License 1.0 · Free personal and commercial use",
        source: "https://github.com/iranmonitor/imonitor/blob/v2.2.0/docs/installer-upgrade.md",
        access: "Forward guest 127.0.0.1:6060 over SSH. Sign in at /admin/login as admin with /opt/imonitor/initial-password, rotate the password and remove the file.",
        status: "Preview · New installation only. The official installer sets up a privileged guest service and network utilities. Use a dedicated VM.",
        ports: &["6060/tcp (loopback)"],
        installable: true,
        ..PANEL
    },
    Manifest {
        id: "cgpanel",
        name: "CGPanel",
        description: "Host websites, APIs, bots and databases in isolated tenant workspaces.",
        version: "0.8.0 development alpha",
        license: "AGPL-3.0",
        source: "https://github.com/ItzGlace/CGPanel/blob/v0.8.0/docs/INSTALLATION.md",
        access: "Use HTTPS on 2083. Verify the certificate and read the initial administrator credentials privately in /root/cgpanel-initial-admin.txt.",
        status: "Manual setup on a dedicated Ubuntu 24.04 amd64 test VM with cgroups v2. Confirm the public IPv4 address, SSH access and firewall replacement before setup.",
        min_vcpus: 0,
        min_memory_mib: 0,
        min_disk_gib: 0,
        ports: &["2083/tcp", "22/tcp", "80/tcp", "443/tcp", "53/tcp+udp"],
        oses: &["ubuntu"],
        ..PANEL
    },
    Manifest {
        id: "cpanel",
        name: "cPanel & WHM",
        description: "Manage hosting accounts, domains, email and reseller access.",
        license: "Commercial license per public static IP",
        source: "https://docs.cpanel.net/installation-guide/install/",
        access: "Restrict WHM (2087) and cPanel (2083) to trusted clients over TLS.",
        status: "Requires a clean guest, working public DNS and license validation. The vendor bootstrap is mutable.",
        min_memory_mib: 2048,
        min_disk_gib: 20,
        ports: &["2087/tcp", "2083/tcp", "80/tcp", "443/tcp"],
        oses: &["almalinux", "cloudlinux", "rocky", "ubuntu"],
        ..PANEL
    },
    Manifest {
        id: "cyberpanel",
        name: "CyberPanel",
        description: "Host websites with OpenLiteSpeed or LiteSpeed Enterprise.",
        license: "Free OpenLiteSpeed edition or separately licensed Enterprise",
        source: "https://cyberpanel.net/KnowledgeBase/home/install-cyberpanel/",
        access: "Use private HTTPS access to port 8090 and set a unique administrator password.",
        status: "The interactive installer prompts for edition, services and credentials on a fresh guest.",
        ports: &["8090/tcp", "80/tcp", "443/tcp"],
        oses: &["ubuntu", "almalinux", "rocky", "rhel", "cloudlinux"],
        ..PANEL
    },
    Manifest {
        id: "cloudpanel",
        name: "CloudPanel",
        description: "Manage websites, databases and reverse proxies.",
        version: "CE v2",
        license: "Free Community Edition under CloudPanel license terms",
        source: "https://www.cloudpanel.io/docs/v2/getting-started/other/",
        access: "Restrict TCP 8443 before installation and claim the first administrator account immediately.",
        status: "The first visitor can register as administrator. The installer also imports external repository keys.",
        min_memory_mib: 2048,
        ports: &["8443/tcp", "80/tcp", "443/tcp"],
        ..PANEL
    },
    Manifest {
        id: "hestiacp",
        name: "HestiaCP",
        description: "Run web, email and DNS services from one hosting panel.",
        license: "GPL-3.0",
        source: "https://hestiacp.com/docs/introduction/getting-started",
        access: "Connect over HTTPS on port 8083 through a trusted network.",
        status: "The installer fetches a second script from a moving branch. The minimum RAM excludes ClamAV and SpamAssassin.",
        ports: &["8083/tcp", "80/tcp", "443/tcp"],
        ..PANEL
    },
    Manifest {
        id: "directadmin",
        name: "DirectAdmin",
        description: "Manage shared hosting, reseller accounts and customer services.",
        license: "Active and verified DirectAdmin license",
        source: "https://docs.directadmin.com/getting-started/installation/",
        access: "Use a private connection on TCP 2222. Secure the installer credentials in the guest.",
        status: "Requires license activation, a static IPv4 address, 4 GiB swap and 2 GiB free after OS installation.",
        min_memory_mib: 4096,
        ports: &["2222/tcp", "80/tcp", "443/tcp"],
        oses: &["debian", "ubuntu", "almalinux", "rocky", "rhel", "centos"],
        ..PANEL
    },
    Manifest {
        id: "aapanel",
        name: "aaPanel",
        description: "Manage websites, databases and Linux server services.",
        license: "Free edition or paid Pro subscription",
        source: "https://www.aapanel.com/docs/guide/quickstart.html",
        access: "Keep the generated panel port, login path and credentials private.",
        status: "The interactive installer disables download certificate verification and generates login details.",
        min_memory_mib: 512,
        min_disk_gib: 1,
        ports: &["80/tcp", "443/tcp", "Dynamic management port"],
        oses: &["debian", "ubuntu", "almalinux", "rocky", "centos"],
        ..PANEL
    },
    Manifest {
        id: "3x-ui",
        name: "3X-UI",
        category: "Networking",
        description: "MHSanaei's Xray management panel for personal testing.",
        license: "GPL-3.0",
        version: "v3.13.0",
        source: "https://github.com/MHSanaei/3x-ui/blob/v3.13.0/README.md",
        access: "Keep management private in an isolated lab and follow the upstream security guide.",
        status: "Upstream advises against production use. The sample Compose configuration requests network privileges.",
        min_vcpus: 0,
        min_memory_mib: 0,
        min_disk_gib: 0,
        ports: &["2053/tcp"],
        ..PANEL
    },
    Manifest {
        id: "webmin",
        name: "Webmin",
        description: "Administer Linux accounts, packages and services over a private HTTPS connection.",
        version: "2.690",
        license: "BSD-3-Clause",
        source: "https://webmin.com/download/",
        access: "Forward guest 127.0.0.1:10000 over SSH. Verify the TLS certificate, then sign in with an authorized guest account.",
        status: "New installations only on Debian 12/13 or Ubuntu 22.04/24.04 amd64. Requires systemd and an existing password-enabled administrator.",
        ports: &["10000/tcp (loopback)"],
        fields: &[Field {
            name: "startup",
            label: "Service startup",
            default: "Start once",
            options: &["Start once", "Enable at boot"],
            help: "Start once leaves the service disabled after the next reboot.",
        }],
        installable: true,
        ..PANEL
    },
];

pub(super) fn script(id: &str) -> Option<&'static str> {
    match id {
        "webmin" => Some(include_str!("webmin.sh")),
        "imonitor" => Some(include_str!("imonitor.sh")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panel_recipes_require_conflict_checks_and_manual_recovery() {
        for entry in ENTRIES {
            assert!(entry.control_panel && !entry.retry_safe, "{}", entry.id);
            assert_eq!(script(entry.id).is_some(), entry.installable);
        }
    }

    #[test]
    fn imonitor_verifies_release_before_setup_and_cgpanel_requires_operator_review() {
        let body = script("imonitor").unwrap();
        let setup = body.find("/bin/bash ./install.sh").unwrap();
        let before = &body[..setup];
        assert!(before.contains("/releases/download/v2.2.0"));
        assert!(before.contains("2ec1fb17bdafb0e5e683df38ceb7be9ddd4bebd5fb0b33ead8df254144d346d9"));
        assert!(before.contains("sha256sum --check --strict sha256sums.txt"));
        assert!(before.contains("IMONITOR_LOCAL_RELEASE_DIR="));
        assert!(before.contains("IMONITOR_MANIFEST_SHA256="));
        assert!(body[setup..].contains("127.0.0.1:6060/admin/login"));
        assert!(body[setup..].contains("systemctl is-active"));
        let cg = ENTRIES.iter().find(|item| item.id == "cgpanel").unwrap();
        assert!(!cg.installable && cg.control_panel);
        assert_eq!(cg.oses, &["ubuntu"]);
        assert!(include_str!("panel-check.sh").contains("/etc/cgpanel"));
    }

    #[test]
    fn webmin_checks_the_pinned_package_before_install_and_binds_privately() {
        let body = script("webmin").unwrap();
        let install = body.find("dpkg --install").unwrap();
        assert!(body[..install].contains("webmin_2.690_all.deb"));
        assert!(body[..install].contains("e934d63078c7b60e60e5cda73a4545b1198f8a21a3b62960d4b989fabf65ae33"));
        assert!(body[..install].contains("sha256sum --check --strict"));
        assert!(body[..install].contains("ConditionPathExists="));
        assert!(body[..install].contains("allow=127.0.0.1 listen=0"));
        let start = body.find("systemctl start webmin").unwrap();
        assert!(body[install..start].contains("bind=127.0.0.1"));
        assert!(body[start..].contains("ss -H -lnt"));
        assert!(body[start..].contains("disable --now webmin"));
    }
}
