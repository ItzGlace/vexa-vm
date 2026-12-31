# Application catalog

Open **Applications** with an administrator session and select a guest. The same catalog is available during creation. See [application jobs](APPLICATIONS.md) for authorization, timeouts, progress, audit events and retry rules.

The automatic recipes are a **preview**. The sources, package versions and image digests were reviewed. The release checks exercise validation and script syntax. They cannot confirm end-to-end installation on your particular network, cloud image or repository mirror. Use a disposable guest before adopting a recipe in production.

## Guest requirements

- Use a dedicated amd64 guest running Debian 12 or 13, or Ubuntu 22.04 or 24.04, with systemd, QEMU Guest Agent and working signed APT sources. MySQL requires Ubuntu. These are the target versions for automatic jobs. Manual entries link to the vendor's own requirements.
- Allow guest DNS and outbound package and registry access. Check free disk space, the VM firewall and existing services. The displayed resource thresholds are admission checks on the VM allocation. A zero minimum means the vendor did not specify a fixed requirement. Allocation alone cannot guarantee free space inside the guest.
- The approval is for a guest-root process. Vexa sends a fixed recipe to the guest over QGA. It does not run the script on the hypervisor. The guest verifies its OS release and architecture before package changes. The backend rejects unknown options, including passwords and arbitrary commands.
- Never publish a setup wizard directly. Tunnel to the loopback port shown in the completed job, claim the administrator account, rotate initial passwords and configure TLS. An SSH tunnel to guest Grafana, for example, uses `ssh -N -L 3000:127.0.0.1:3000 admin@guest.example`. Keep local guest accounts restricted during initial setup.
- Installing Docker changes guest networking. Docker can publish ports independently of a guest firewall. Recipes bind published container ports to the guest loopback address and require Docker Engine 28 or newer because [older versions can expose loopback ports on the same network](https://docs.docker.com/engine/network/port-publishing/). Vexa does not open a hypervisor port. Do not grant untrusted accounts Docker access.
- A failed installation may leave packages, volumes or credentials inside the guest. Inspect the guest package log and service journal first. Retry only when the job offers that action. Jobs using generated credentials or persistent containers require manual review. Vexa never removes a pre-existing data volume to make an installation succeed.

## Signed package recipes

Vexa uses the guest distribution's signed packages for the following tools. This keeps security updates on the normal distribution channel. Exact versions depend on the configured release and mirrors. The recipes reject APT removals and skip upgrades of already installed target packages. Review any third-party sources and pinning in the guest before approval.

| Application and documentation | Installed components | Post-installation check |
| --- | --- | --- |
| [Nginx](https://nginx.org/en/linux_packages.html) · [Ubuntu](https://ubuntu.com/server/docs/how-to/web-services/install-nginx/) | `nginx` | Configuration test and active service |
| [Apache HTTP Server](https://httpd.apache.org/docs/2.4/install.html) | `apache2` | Configuration test and active service |
| [PHP](https://www.php.net/manual/en/install.unix.debian.php) | `php-cli`, optional `php-fpm` | CLI version and selected FPM service |
| [MySQL](https://dev.mysql.com/doc/refman/8.4/en/linux-installation-native.html) · [Ubuntu](https://ubuntu.com/server/docs/how-to/databases/install-mysql/) | `mysql-server` | Active MySQL service |
| [MariaDB](https://mariadb.com/docs/server/server-management/install-and-upgrade-mariadb/installing-mariadb/binary-packages/installing-mariadb-deb-files) | `mariadb-server` | Active MariaDB service |
| [PostgreSQL on Debian](https://www.postgresql.org/download/linux/debian/) · [Ubuntu](https://www.postgresql.org/download/linux/ubuntu/) | `postgresql` | Service and `pg_isready` |
| [Redis](https://redis.io/docs/latest/operate/oss_and_stack/install/install-stack/apt/) | `redis-server`, `redis-tools` | Active Redis service |
| [HAProxy](https://haproxy.debian.net/) | `haproxy` | Validate configuration. Configure listeners and upstreams separately. |

Apache and Nginx share port 80. MySQL and MariaDB use the same data directory. The paired recipes reject the other server package. A fresh web server can listen on public interfaces, so restrict guest ingress before approving installation. The service startup option either retains the package policy or explicitly enables the unit now and at boot.

### Docker Engine and Compose

For fresh installs Vexa uses the [Docker Debian](https://docs.docker.com/engine/install/debian/) or [Ubuntu](https://docs.docker.com/engine/install/ubuntu/) signed repository and the [Compose plugin](https://docs.docker.com/compose/install/linux/). It verifies the scoped signing key by SHA-256 before installing it. The repository source and key paths are specific to Vexa. Existing files must match. A conflicting runtime causes a failure instead of a package removal.

The amd64 packages were checked in the official Debian bookworm and trixie and Ubuntu jammy and noble stable indexes. The pinned base versions are Docker CE and CLI 29.10.2, containerd.io 2.4.3, Buildx 0.39.1 and Compose 5.8.1. A missing version or changed key stops that operation. Existing local engines are checked without replacing their runtime. Keep guest components updated after installation.

## Application and panel recipes

- [Portainer CE, Gitea and Uptime Kuma](CATALOG-CONTAINERS.md) use pinned images. Coolify and Pterodactyl link to manual configuration.
- [WordPress, Nextcloud, GitLab CE, Grafana OSS and Prometheus](CATALOG-WEBAPPS.md) use pinned images. Read the service-specific setup and credential handoff instructions.
- [Hosting, administration and monitoring panels](CATALOG-PANELS.md) include a pinned Webmin package and an iMonitor 2.2.0 preview with a verified installer and release manifest. CGPanel, cPanel & WHM, CyberPanel, CloudPanel, HestiaCP, DirectAdmin, aaPanel and 3X-UI require manual review. Vexa does not accept license keys or run a mutable vendor bootstrap.

Vexa blocks competing panel jobs using its installation history and checks for common panel files and container images inside the guest. Manually installed products in custom directories or renamed images can escape detection. Keep panel guests dedicated.

## Extending the catalog

Add a unique manifest and a matching literal recipe under `src/services/catalog/`. A manual entry must keep `installable` and `retry_safe` false. For an automated recipe, verify sources, review license requirements, pin immutable artifacts where available, document the guest handoff and check operational readiness. Only reviewed select options can choose an alternative branch. Input strings must never become script text. Run `cargo test --locked --lib services::catalog` and validate each supported OS in an isolated guest. Changing a recipe changes its approval digest, so previously approved jobs cannot silently run new instructions.
