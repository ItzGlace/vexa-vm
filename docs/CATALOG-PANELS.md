# Control panel installation

Use a dedicated guest and take a recoverable backup before installing a hosting panel.
Inventory checks catch common panel files and containers. They cannot identify every
custom installation. Never combine hosting panels in the same operating system.
The ports listed in the catalog describe services. Vexa does not open firewall rules
for them. Keep management ports private, including during first login.

## Webmin

The automatic recipe targets a fresh Debian 12 or 13 or Ubuntu 22.04 or 24.04
amd64 guest running systemd and the QEMU guest agent. Allocate at least 1 vCPU,
1 GiB of memory and a 10 GiB disk for this recipe. These are Vexa admission limits.
Ensure the guest has working signed APT sources, HTTPS access to GitHub release
assets, SSH access and an existing password-enabled administrator account.

The [Webmin installation guide](https://webmin.com/download/) documents Debian
package installation and publishes the SHA-256 checksum. The recipe verifies the
[2.690 release](https://github.com/webmin/webmin/releases/tag/2.690) package
`webmin_2.690_all.deb` against
`e934d63078c7b60e60e5cda73a4545b1198f8a21a3b62960d4b989fabf65ae33`.
It checks the package version and name before invoking the guest's package manager.
This pins the installation. Administrators remain responsible for subsequent security
updates. The recipe does not add a third-party APT repository.

The installer holds the first systemd start while it verifies TLS, restricts access to
IPv4 loopback and disables UDP discovery. It checks the running TCP listener before
reporting success. **Start once** starts the service now and disables automatic startup
on the next boot. **Enable at boot** keeps it enabled across restarts.

1. In the guest console, check the server certificate fingerprint with
   `sudo openssl x509 -in /etc/webmin/miniserv.pem -noout -fingerprint -sha256`.
2. On the administrator workstation, replace `user@guest` with the SSH destination
   and run `ssh -N -L 127.0.0.1:10000:127.0.0.1:10000 user@guest`.
3. Visit `https://127.0.0.1:10000/` and compare the certificate fingerprint before
   signing in. Use an authorized guest account. No credential passes through Vexa.

If the job fails, inspect `sudo dpkg --audit`, `sudo systemctl status webmin` and
`sudo ss -lntp` in the guest. A failed or interrupted installation can leave
`/etc/systemd/system/webmin.service.d/10-vexa-install.conf` in place to block
startup. Keep the guard until the package state, TLS and loopback configuration
have been reviewed. Prefer restoring the guest backup over replaying a partial
installation. Automatic retries are disabled for control panels.

The package digest and scripts were checked against the official download.
An end-to-end installation on a disposable Linux guest remains to be verified.

## Vendor-managed installations

The following entries link to official instructions. Vexa rejects installation
requests for them. Review the latest OS and licensing terms directly with the vendor.

| Product and source | Requirements and reason for manual setup |
| --- | --- |
| [cPanel & WHM](https://docs.cpanel.net/installation-guide/install/) | A clean guest, a licensed public static IP and working DNS are required. The bootstrap downloads the current release. Check the [Ubuntu requirements](https://docs.cpanel.net/installation-guide/system-requirements-ubuntu/) and [service ports](https://docs.cpanel.net/knowledge-base/general-systems-administration/how-to-configure-your-firewall-for-cpanel-services/). |
| [CyberPanel](https://cyberpanel.net/KnowledgeBase/home/install-cyberpanel/) | The interactive installer requests the edition, optional services and an administrator password. Check LiteSpeed Enterprise licensing if selected. Debian is unsupported. |
| [CloudPanel CE](https://www.cloudpanel.io/docs/v2/getting-started/other/) | Check the [OS and memory requirements](https://www.cloudpanel.io/docs/v2/requirements/). The published checksum covers the bootstrap, which imports additional repository keys. Restrict port 8443 before installation to prevent a third party from claiming the first administrator account. |
| [HestiaCP](https://hestiacp.com/docs/introduction/getting-started) | The bootstrap retrieves a distribution-specific installer from a moving branch. Its 1 GiB minimum excludes ClamAV and SpamAssassin. |
| [DirectAdmin](https://docs.directadmin.com/getting-started/installation/) | Requires license verification. Installer URLs and credential files must remain private. Check the [requirements](https://docs.directadmin.com/getting-started/installation/system-requirements.html) for free space, swap, static IPv4 and filesystem quotas. |
| [aaPanel](https://www.aapanel.com/docs/guide/quickstart.html) | The documented bootstrap disables certificate verification and prompts for installation. Obtain and verify a trusted installer separately. Protect its generated management URL, port and credentials. |
| [3X-UI](https://github.com/MHSanaei/3x-ui/blob/v3.13.0/README.md) | Upstream recommends personal use only and warns against production use. The [sample Compose file](https://github.com/MHSanaei/3x-ui/blob/v3.13.0/docker-compose.yml) requests additional network capabilities. No official hardware minimum was established. |

CGPanel needs an authoritative project URL before an installer or documentation link can be reviewed.
