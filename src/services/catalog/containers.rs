//! Run only fixed, digest-pinned images on the guest's local Docker engine.
use super::{Field, Manifest};

pub(super) const RESTART: &[Field] = &[Field {
    name: "startup",
    label: "Container restart policy",
    default: "Unless stopped",
    options: &["Unless stopped", "Enable at boot"],
    help: "Unless stopped respects a manual stop across Docker restarts. Enable at boot restarts the container whenever Docker starts.",
}];

pub(super) const ENTRIES: &[Manifest] = &[
    Manifest {
        id: "portainer",
        name: "Portainer CE",
        category: "Containers",
        description: "Manage Docker on this guest. The Docker socket grants guest root privileges.",
        version: "2.45.6 LTS",
        license: "Zlib (Community Edition)",
        source: "https://docs.portainer.io/start/install-ce/server/docker/linux",
        access: "Forward guest port 9443 over SSH. Open https://127.0.0.1:9443, verify the guest certificate and sign in as admin with /root/vexa-portainer/password. Rotate immediately.",
        status: "Dedicated guest. Installs Docker and grants access to the guest Docker socket.",
        min_vcpus: 1,
        min_memory_mib: 2048,
        min_disk_gib: 16,
        ports: &["9443/tcp"],
        oses: &["debian", "ubuntu"],
        fields: RESTART,
        installable: true,
        control_panel: true,
        retry_safe: false,
    },
    Manifest {
        id: "uptime-kuma",
        name: "Uptime Kuma",
        category: "Monitoring",
        description: "Uptime monitoring, notifications and status pages with local storage.",
        version: "2.5.13",
        license: "MIT",
        source: "https://github.com/louislam/uptime-kuma/blob/2.5.13/README.md#-how-to-install",
        access: "Forward guest port 3001 over SSH. Open http://127.0.0.1:3001 and create the administrator immediately.",
        status: "Dedicated guest with local Docker storage. First visitor can claim the account.",
        min_vcpus: 1,
        min_memory_mib: 2048,
        min_disk_gib: 16,
        ports: &["3001/tcp"],
        oses: &["debian", "ubuntu"],
        fields: RESTART,
        installable: true,
        control_panel: false,
        retry_safe: false,
    },
    Manifest {
        id: "gitea",
        name: "Gitea",
        category: "Development",
        description: "Git hosting with SQLite and persistent repositories, accessed over HTTP via SSH forwarding.",
        version: "29.0.0",
        license: "MIT",
        source: "https://docs.gitea.com/installation/install-with-docker",
        access: "Forward guest port 3000 over SSH. Open http://127.0.0.1:3000 and complete the wizard with SQLite and an administrator account.",
        status: "Dedicated guest. First visitor can configure this instance. Git SSH is disabled.",
        min_vcpus: 1,
        min_memory_mib: 2048,
        min_disk_gib: 16,
        ports: &["3000/tcp"],
        oses: &["debian", "ubuntu"],
        fields: RESTART,
        installable: true,
        control_panel: false,
        retry_safe: false,
    },
    Manifest {
        id: "coolify",
        name: "Coolify",
        category: "Containers",
        description: "Self-hosted deployment platform for web applications and services.",
        version: "4.7.13",
        license: "Apache-2.0",
        source: "https://coolify.io/docs/get-started/installation",
        access: "Restrict dashboard access before creating the first administrator. Review SSH and proxy rules.",
        status: "Manual setup. Review the installer, SSH keys and firewall changes on a dedicated guest.",
        min_vcpus: 2,
        min_memory_mib: 2048,
        min_disk_gib: 10,
        ports: &["22/tcp", "80/tcp", "443/tcp", "8000/tcp", "6001/tcp", "6002/tcp"],
        oses: &["debian", "ubuntu"],
        fields: &[],
        installable: false,
        control_panel: true,
        retry_safe: false,
    },
    Manifest {
        id: "pterodactyl",
        name: "Pterodactyl Panel",
        category: "Containers",
        description: "Game server control panel. Install Wings separately on each compute node.",
        version: "2.0.0",
        license: "MIT",
        source: "https://docs.pterodactyl.io/v2/panel/docker",
        access: "Configure a domain and TLS. Run the migrations and interactive administrator setup inside the guest.",
        status: "Manual setup. Plan resources for the database, Redis and mail. Back up keys before launch.",
        min_vcpus: 0,
        min_memory_mib: 0,
        min_disk_gib: 0,
        ports: &["80/tcp", "443/tcp"],
        oses: &["debian", "ubuntu"],
        fields: &[],
        installable: false,
        control_panel: true,
        retry_safe: false,
    },
];

// Match only compile-time literals. Do not accept an image, device, mount or
// command from the caller. Separate bridges isolate first-visit setup screens.
macro_rules! container {
    ($name:literal, $image:literal, $port:literal, $path:literal, $start:literal, $probe:literal) => {
        concat!(
            "\nname=",
            $name,
            "\nimage=",
            $image,
            "\nport=",
            $port,
            "\npath=",
            $path,
            "\n",
            r#"
test ! -e "/root/$name" && test ! -L "/root/$name" || exit 67
for sockets in /proc/net/tcp /proc/net/tcp6; do
    if test -r "$sockets"; then
        awk -v p="$(printf ':%04X$' "$port")" '$2 ~ p && $4 == "0A" { exit 1 }' "$sockets"
    fi
done
unset DOCKER_API_VERSION
docker_install
test -S /var/run/docker.sock
volume=${name}-data
network=${name}-net
# A failed listing must abort, even when Docker has become unavailable.
containers=$(docker container ls -a --format '{{.Names}}')
volumes=$(docker volume ls -q)
networks=$(docker network ls --format '{{.Name}}')
for resource in "$name" "$volume" "$network"; do
    if printf '%s\n' "$containers" "$volumes" "$networks" | grep -Fxq "$resource"; then exit 67; fi
done
docker pull "$image"
docker network create "$network"
docker volume create --driver local "$volume"
start_container() {
    restart=unless-stopped
    if [ "$start_on_boot" = 1 ]; then restart=always; fi
    docker run -d --name "$name" --network "$network" --restart "$restart" \
        --publish "127.0.0.1:$port:$port" \
        --mount "type=volume,src=$volume,dst=$path" "$@"
}
"#,
            $start,
            "\n",
            r#"
attempt=0
until "#,
            $probe,
            r#"; do
    attempt=$((attempt + 1))
    test "$attempt" -lt 45
    sleep 2
done
test "$(docker inspect --type container --format '{{.State.Running}}' "$name")" = true
test "$(docker port "$name" "$port/tcp")" = "127.0.0.1:$port"
"#
        )
    };
}

pub(super) fn script(id: &str) -> Option<&'static str> {
    match id {
        "portainer" => Some(container!(
            "vexa-portainer",
            "docker.io/portainer/portainer-ce@sha256:5f54937b7cd8db38d917f529153ad77bdd79752fc6beef9b34b45c6ef305ab9f",
            "9443",
            "/data",
            r#"
mkdir -m 0700 /root/vexa-portainer
head -c 32 /dev/urandom | base64 > /root/vexa-portainer/password
test "$(wc -c < /root/vexa-portainer/password)" -eq 45
start_container --mount type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock \
    --mount type=bind,src=/root/vexa-portainer/password,dst=/run/initial-password,readonly \
    "$image" --admin-password-file /run/initial-password
"#,
            // This sends no credentials. The new service has a self-signed certificate.
            "curl -q --noproxy '*' -kfSs --max-time 3 -o /dev/null https://127.0.0.1:9443/"
        )),
        "uptime-kuma" => Some(container!(
            "vexa-uptime-kuma",
            "docker.io/louislam/uptime-kuma@sha256:d4cc60d8f4f2b103425ae4206ddbb2f2cc8f01b3280c7b9f9b4f1a5dc9eb279e",
            "3001",
            "/app/data",
            r#"start_container "$image""#,
            "curl -q --noproxy '*' -fSs --max-time 3 -o /dev/null http://127.0.0.1:3001/"
        )),
        "gitea" => Some(container!(
            "vexa-gitea",
            "docker.gitea.com/gitea@sha256:33bc0c980fc8e4b4760f14b4c0beeed6c0539127f8c14d7b1a474091b54b2605",
            "3000",
            "/data",
            r#"
mkdir -m 0700 /root/vexa-gitea
docker run --rm --log-driver none --network none --user git --entrypoint /app/gitea/gitea \
    "$image" generate secret SECRET_KEY > /root/vexa-gitea/key
test -s /root/vexa-gitea/key
# Only root can traverse the guest directory. The mounted file must be
# readable by the container's git account.
chmod 0444 /root/vexa-gitea/key
start_container --mount type=bind,src=/root/vexa-gitea/key,dst=/run/gitea-key,readonly \
    -e GITEA__security__SECRET_KEY__FILE=/run/gitea-key \
    -e DISABLE_SSH=true -e DISABLE_REGISTRATION=true -e DB_TYPE=sqlite3 "$image"
"#,
            "curl -q --noproxy '*' -fSs --max-time 3 -o /dev/null http://127.0.0.1:3000/"
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_containers_require_new_state_and_guest_loopback() {
        for app in ENTRIES {
            let Some(body) = script(app.id) else {
                assert!(!app.installable);
                continue;
            };
            assert!(app.installable && !app.retry_safe);
            let image = body.lines().find_map(|line| line.strip_prefix("image=")).unwrap();
            let (_, digest) = image.split_once("@sha256:").unwrap();
            assert_eq!(digest.len(), 64);
            assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(body.contains("--publish \"127.0.0.1:$port:$port\""));
            assert!(body.contains("docker volume ls -q"));
            assert!(body.contains("docker port \"$name\""));
            assert!(!body.contains("--privileged") && !body.contains("docker rm"));
            assert_eq!(body.contains("src=/var/run/docker.sock"), app.id == "portainer");
        }
    }

    #[test]
    fn generated_secrets_stay_in_the_guest() {
        let portainer = script("portainer").unwrap();
        assert!(portainer.contains("--admin-password-file /run/initial-password"));
        assert!(!portainer.contains("--no-setup-token"));
        let gitea = script("gitea").unwrap();
        assert!(gitea.contains("--log-driver none --network none"));
        assert!(gitea.contains("GITEA__security__SECRET_KEY__FILE"));
    }
}
