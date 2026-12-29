# Web application previews

Use a dedicated amd64 test guest with QEMU Guest Agent, systemd, Debian 12/13 or Ubuntu 22.04/24.04 and outbound HTTPS. The guest installs Docker if absent and requires Engine 28 or newer for [loopback publishing](https://docs.docker.com/engine/network/port-publishing/). Review Docker's firewall changes before approving. Minimums in the panel are Vexa admission thresholds. Size storage, memory and backups for the workload.

These recipes are previews. Upstream documentation and registry digests were checked. Complete deployments on KVM guests have not been verified. Success requires each recipe's readiness check. It does not certify a production configuration.

## Access from an administrator workstation

For a local endpoint, forward its port over an authenticated SSH connection to the **guest**. For example, run `ssh -N -L 127.0.0.1:3000:127.0.0.1:3000 operator@guest` and open `http://127.0.0.1:3000`. Use an actual SSH login and guest address. Retrieve credentials privately as guest root. Rotate initial credentials immediately. Never paste them into panel logs or tickets.

| Application | First use and verification |
| --- | --- |
| [WordPress 7.2.0](https://hub.docker.com/_/wordpress) | Forward 8080. Open `/wp-admin/install.php`, sign into HTTP Basic as `setup` with `/var/lib/vexa-wordpress/setup`, then [create the site and its own admin account](https://developer.wordpress.org/advanced-administration/before-install/howto-install/). The probe requires 401 without credentials and 200 with them. Check the site URL before enabling public HTTPS. |
| [Nextcloud 35.0.4](https://github.com/nextcloud/docker) | Forward 8081. The recipe requires `status.php` to report an installed instance. Sign in as `admin` with `/var/lib/vexa-nextcloud/admin`. Set trusted domains and configure HTTPS, cron and backups before sharing files. |
| [GitLab CE 19.7.0](https://docs.gitlab.com/install/docker/installation/) | Set the guest FQDN and configure a [TLS reverse proxy](https://docs.gitlab.com/omnibus/settings/nginx/) on this guest before installation. Use a trusted certificate on 443, preserve the host and forward HTTPS requests to HTTP on 127.0.0.1:8929. Restrict access until setup is complete. Allow 30–60 minutes. The container must be healthy and the HTTPS sign-in page must return 200. Sign in as `root` using `/etc/gitlab/initial_root_password` inside `vexa-gitlab` within 24 hours. Review registration and email settings. Git over SSH is not published. |
| [Grafana OSS 13.4.1](https://grafana.com/docs/grafana/latest/setup-grafana/configure-docker/) | Forward 3000. Sign in as `admin` with `/var/lib/vexa-grafana/admin`. The probe checks `/api/health`. Configure data sources before creating dashboards. |
| [Prometheus 3.17.0](https://prometheus.io/docs/prometheus/latest/installation/) | Forward 9090. The probe checks `/-/ready`. The upstream configuration scrapes itself. Configure your targets and retention. All guest users can access the local endpoint. Keep it private. |

## Integrity and recovery

[Recipes](../src/services/catalog/webapps.rs) pin immutable image digests. The release tags checked against Docker Hub and the registry were `wordpress:7.2.0-php8.4-apache`, `nextcloud:35.0.4-apache`, `mariadb:11.4.14`, `gitlab/gitlab-ce:19.7.0-ce.0`, `grafana/grafana:13.4.1` and `prom/prometheus:v3.17.0`. WordPress and Nextcloud each get a separate [MariaDB](https://mariadb.com/kb/en/mariadb-server-docker-official-image-environment-variables/) container on a private Docker bridge. Database ports remain unpublished.

Inspect `docker ps -a` and `docker volume ls --filter label=vm.vexa.stack=vexa-wordpress` inside the guest, substituting the app ID as needed. The root-only directory `/var/lib/vexa-<id>` contains volume references and any generated secret files. Preserve its permissions and encrypt backups. Containers receive only the required files as read-only mounts. Keep these files for restarts. Back up database contents and all volumes consistently. The installer refuses collisions, preserves partial state and disables automatic retries. Investigate errors in the guest before restoring a snapshot or installing on a fresh guest.
