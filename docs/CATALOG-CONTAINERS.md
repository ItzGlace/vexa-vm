# Container applications

Use a dedicated Debian 12/13 or Ubuntu 22.04/24.04 amd64 guest with systemd, QEMU Guest Agent, outbound HTTPS and local Docker storage. Automated installs require at least 1 vCPU, 2 GiB RAM and 16 GiB disk. Allow additional disk for repositories, history and backups.

The guest installs Docker CE if needed. An existing local Docker Engine must be [version 28 or newer](https://docs.docker.com/engine/network/port-publishing/) for loopback publishing. Vexa checks for existing names and listeners, pulls the pinned image, creates a dedicated bridge and named volume, and verifies the local HTTP response, running state and port mapping. It leaves firewall rules unchanged at the panel level. Docker manages its own bridge and forwarding rules inside the guest. The default **Unless stopped** policy preserves an intentional stop. **Enable at boot** uses Docker's `always` policy when the daemon starts.

## First access

Forward the guest port over a trusted SSH connection. For instance, for Uptime Kuma run the following on the administrator workstation with the actual SSH destination.

```sh
ssh -N -L 127.0.0.1:3001:127.0.0.1:3001 admin@guest
```

Keep the guest free of untrusted local users and workloads until setup finishes. Loopback is accessible to local guest processes. Complete first-visitor setup immediately. An installation success confirms the container started and the endpoint responded. You still need to finish the application-specific steps below.

| Application | Guest endpoint | First administrator action |
| --- | --- | --- |
| [Portainer CE 2.45.6](https://docs.portainer.io/start/install-ce/server/docker/linux) | `https://127.0.0.1:9443` | Verify the self-signed certificate through the guest. Read `/root/vexa-portainer/password` privately as guest root. Sign in as `admin` and rotate the password. |
| [Uptime Kuma 2.5.13](https://github.com/louislam/uptime-kuma/blob/2.5.13/README.md) | `http://127.0.0.1:3001` | Create the first account, enable MFA and configure monitors. Use local storage because NFS is unsupported. |
| [Gitea 29.0.0](https://docs.gitea.com/installation/install-with-docker) | `http://127.0.0.1:3000` | Complete the SQLite wizard and explicitly create an administrator. Keep public registration and SSH disabled until access policy is ready. |

Portainer has root-equivalent control of this guest through its Docker socket. Only Portainer receives this mount. The guest generates the initial password in a protected directory and uses Portainer's [password file mechanism](https://docs.portainer.io/faqs/installing/setup-token) to prevent setup tokens from appearing in container logs. The readiness probe accepts only this newly created local HTTPS endpoint's self-signed certificate without authentication. It sends no credentials. After rotating the password, keep the protected file in place until the container is recreated without the initial password mount and argument. The file has no effect on an existing administrator password.

Gitea generates its own encryption key in an isolated, non-logging container. Back up `/root/vexa-gitea/key` securely with its data volume. This key is readable inside the Gitea container through a read-only mount. The parent directory is accessible only to guest root. Retain the same key on restore.

## Verification and failure recovery

The [pinned recipes](../src/services/catalog/containers.rs) use SHA-256 image index digests verified against the upstream registries. Review each new release's installation instructions, compare the image manifest digest and confirm a Linux amd64 image before updating a pin.

| Docker name | Upstream tag | Registry digest |
| --- | --- | --- |
| `vexa-portainer` | [portainer/portainer-ce:2.45.6](https://hub.docker.com/v2/repositories/portainer/portainer-ce/tags/2.45.6) | `sha256:5f54937b7cd8db38d917f529153ad77bdd79752fc6beef9b34b45c6ef305ab9f` |
| `vexa-uptime-kuma` | [louislam/uptime-kuma:2.5.13](https://hub.docker.com/v2/repositories/louislam/uptime-kuma/tags/2.5.13) | `sha256:d4cc60d8f4f2b103425ae4206ddbb2f2cc8f01b3280c7b9f9b4f1a5dc9eb279e` |
| `vexa-gitea` | [docker.gitea.com/gitea:29.0.0](https://docker.gitea.com/v2/gitea/manifests/29.0.0) | `sha256:33bc0c980fc8e4b4760f14b4c0beeed6c0539127f8c14d7b1a474091b54b2605` |

If setup fails, inspect the guest with `sudo docker ps -a`, `sudo docker volume ls` and `sudo docker network ls`. Check for port conflicts, insufficient storage and blocked registry access. Each volume uses the Docker name plus `-data`, and its bridge ends in `-net`. Repeated installs refuse existing state. Automatic retries are disabled because a partial launch can create persistent data or administrator credentials. Back up the data and inspect the original deployment before repairing or replacing it.

## Manual deployment entries

- [Coolify 4.7.13](https://coolify.io/docs/get-started/installation) requires a dedicated server with SSH access and a reviewed installation process. Confirm which [proxy, terminal and dashboard ports](https://coolify.io/docs/core/infrastructure/servers/firewall) are needed. The panel never pipes the upstream remote installer to a shell.
- [Pterodactyl Panel 2.0.0](https://docs.pterodactyl.io/v2/panel/docker) requires MariaDB or MySQL, Redis, site-specific mail and domain settings, protected application keys, migrations and administrator creation. Follow the [versioned Compose example](https://github.com/pterodactyl/panel/blob/v2.0.0/docker-compose.example.yml) and pin the selected images. Install Wings separately on each game server node.
