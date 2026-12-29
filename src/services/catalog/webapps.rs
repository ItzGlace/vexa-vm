//! Guest Docker recipes. See docs/CATALOG-WEBAPPS.md for the upstream
//! release references and the guest administrator's handoff steps.
use super::{containers::RESTART, Manifest};

pub(super) const ENTRIES: &[Manifest] = &[
    Manifest {
        id: "wordpress",
        name: "WordPress",
        description: "Apache, PHP 8.4 and a private MariaDB database for a new site.",
        category: "Web apps",
        version: "7.2.0 · MariaDB 11.4.14",
        license: "GPL-2.0-or-later",
        source: "https://hub.docker.com/_/wordpress",
        access: "Tunnel to 127.0.0.1:8080/wp-admin/install.php. Use setup and the guest file /var/lib/vexa-wordpress/setup for HTTP authentication.",
        status: "Preview · Complete the protected site wizard before publishing.",
        min_vcpus: 2,
        min_memory_mib: 2048,
        min_disk_gib: 16,
        ports: &["8080/tcp (loopback)"],
        oses: &["ubuntu", "debian"],
        fields: RESTART,
        installable: true,
        control_panel: false,
        retry_safe: false,
    },
    Manifest {
        id: "nextcloud",
        name: "Nextcloud",
        description: "Self-hosted files and collaboration with a dedicated MariaDB database.",
        category: "Web apps",
        version: "35.0.4 · MariaDB 11.4.14",
        license: "AGPL-3.0-or-later",
        source: "https://github.com/nextcloud/docker",
        access: "Tunnel to 127.0.0.1:8081. Sign in as admin with the guest file /var/lib/vexa-nextcloud/admin. Rotate on first login.",
        status: "Preview · Configure trusted domains and HTTPS before public access.",
        min_vcpus: 2,
        min_memory_mib: 4096,
        min_disk_gib: 32,
        ports: &["8081/tcp (loopback)"],
        oses: &["ubuntu", "debian"],
        fields: RESTART,
        installable: true,
        control_panel: false,
        retry_safe: false,
    },
    Manifest {
        id: "gitlab",
        name: "GitLab Community Edition",
        description: "Git repositories, issue tracking and CI coordination over HTTPS.",
        category: "Web apps",
        version: "19.7.0-ce.0",
        license: "MIT · Community Edition",
        source: "https://docs.gitlab.com/install/docker/installation/",
        access: "Use HTTPS on the guest FQDN. Read /etc/gitlab/initial_root_password in the vexa-gitlab container and rotate within 24 hours.",
        status: "Preview · Requires a guest FQDN and existing local TLS proxy to 127.0.0.1:8929. Allow 30–60 minutes.",
        min_vcpus: 8,
        min_memory_mib: 16384,
        min_disk_gib: 64,
        ports: &["8929/tcp (loopback)", "443/tcp (existing proxy)"],
        oses: &["ubuntu", "debian"],
        fields: RESTART,
        installable: true,
        control_panel: false,
        retry_safe: false,
    },
    Manifest {
        id: "grafana",
        name: "Grafana OSS",
        description: "Dashboards and alerting with a persistent data volume.",
        category: "Monitoring",
        version: "13.4.1",
        license: "AGPL-3.0-only",
        source: "https://grafana.com/docs/grafana/latest/setup-grafana/installation/docker/",
        access: "Tunnel to 127.0.0.1:3000. Sign in as admin with the guest file /var/lib/vexa-grafana/admin. Rotate on first login.",
        status: "Preview · Add data sources after signing in.",
        min_vcpus: 1,
        min_memory_mib: 2048,
        min_disk_gib: 16,
        ports: &["3000/tcp (loopback)"],
        oses: &["ubuntu", "debian"],
        fields: RESTART,
        installable: true,
        control_panel: false,
        retry_safe: false,
    },
    Manifest {
        id: "prometheus",
        name: "Prometheus",
        description: "Time-series storage and metrics queries with a persistent volume.",
        category: "Monitoring",
        version: "3.17.0",
        license: "Apache-2.0",
        source: "https://prometheus.io/docs/prometheus/latest/installation/",
        access: "Tunnel to 127.0.0.1:9090. The endpoint has no authentication. Restrict guest access.",
        status: "Preview · Starts with the upstream self-monitoring configuration.",
        min_vcpus: 2,
        min_memory_mib: 2048,
        min_disk_gib: 16,
        ports: &["9090/tcp (loopback)"],
        oses: &["ubuntu", "debian"],
        fields: RESTART,
        installable: true,
        control_panel: false,
        retry_safe: false,
    },
];

// The caller supplies set -eu, OS and architecture checks and docker_install.
macro_rules! stack {
    ($app:literal, $port:literal, $image:literal, $body:expr) => {
        concat!(
            "app=vexa-",
            $app,
            "\nport=",
            $port,
            "\nimage=",
            $image,
            "\n",
            r#"
umask 077
base=/var/lib/$app
test ! -e "$base"
test ! -L "$base"
for sockets in /proc/net/tcp /proc/net/tcp6; do
    if test -r "$sockets"; then
        awk -v p="$(printf ':%04X$' "$port")" '$2 ~ p && $4 == "0A" { exit 1 }' "$sockets"
    fi
done
policy=unless-stopped
if [ "$start_on_boot" = 1 ]; then policy=always; fi
unset DOCKER_API_VERSION
docker_install
if test "$app" = vexa-gitlab; then
    curl -qs --noproxy '*' --max-time 10 --resolve "$fqdn:443:127.0.0.1" "https://$fqdn/" -o /dev/null
fi
if docker container inspect "$app" >/dev/null 2>&1; then exit 1; fi
if docker network inspect "$app" >/dev/null 2>&1; then exit 1; fi
docker pull "$image" >/dev/null
mkdir -m 700 "$base"
docker network create "$app" >/dev/null
volume() {
    docker volume create --label "vm.vexa.stack=$app" > "$base/$1-volume"
    grep -Eq '^[0-9a-f]{64}$' "$base/$1-volume"
    cat "$base/$1-volume"
}
secret() {
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$base/$1"
    test "$(wc -c < "$base/$1")" -eq 64
}
await_service() {
    attempts=$1
    shift
    until "$@" >/dev/null 2>&1; do
        attempts=$((attempts - 1))
        test "$attempts" -gt 0 || return 1
        sleep 3
    done
}
http_ok() {
    [ "$(curl -qs --noproxy '*' --max-time 5 -o /dev/null -w '%{http_code}' "$@")" = 200 ]
}
data=$(volume data)
"#,
            $body
        )
    };
}

macro_rules! database {
    ($body:literal) => {
        concat!(
            r#"
db=docker.io/library/mariadb@sha256:a106fece95d9c406df814614fb6c7922df0687a04b38810c794223e12758eca0
if docker container inspect "$app-db" >/dev/null 2>&1; then exit 1; fi
secret db-root
secret db-user
# The parent is root-only. These files must also be readable by the
# unprivileged users inside the respective containers.
chmod 0444 "$base/db-root" "$base/db-user"
storage=$(volume db)
docker run -d --name "$app-db" --network "$app" --network-alias db \
    --restart "$policy" -v "$storage:/var/lib/mysql" \
    -v "$base/db-root:/run/secrets/root:ro" -v "$base/db-user:/run/secrets/user:ro" \
    -e MARIADB_ROOT_PASSWORD_FILE=/run/secrets/root -e MARIADB_ROOT_HOST=localhost \
    -e MARIADB_DATABASE=site -e MARIADB_USER=site -e MARIADB_PASSWORD_FILE=/run/secrets/user \
    "$db" --transaction-isolation=READ-COMMITTED --binlog-format=ROW >/dev/null
await_service 60 docker exec "$app-db" healthcheck.sh --connect --innodb_initialized
"#,
            $body
        )
    };
}

const WORDPRESS: &str = stack!(
    "wordpress",
    "8080",
    "docker.io/library/wordpress@sha256:0e2cddfaa14243973d6954a01d82f73e6c493cb350b4458a1a9230694118b311",
    database!(
        r#"
secret setup
docker run --rm -i --network none --entrypoint php "$image" \
    -r 'echo "setup:", password_hash(stream_get_contents(STDIN), PASSWORD_BCRYPT), PHP_EOL;' \
    < "$base/setup" > "$base/http-users"
grep -q '^setup:\$2y\$' "$base/http-users"
cat > "$base/setup.conf" <<'VEXA_SETUP'
<FilesMatch "^(install|setup-config)\.php$">
    AuthType Basic
    AuthName "Site setup"
    AuthUserFile /run/secrets/http-users
    Require user setup
</FilesMatch>
VEXA_SETUP
chmod 0444 "$base/http-users" "$base/setup.conf"
docker run -d --name "$app" --network "$app" --restart "$policy" \
    -p 127.0.0.1:8080:80 -v "$data:/var/www/html" \
    -v "$base/db-user:/run/secrets/user:ro" -v "$base/http-users:/run/secrets/http-users:ro" \
    -v "$base/setup.conf:/etc/apache2/conf-enabled/vexa-setup.conf:ro" \
    -e WORDPRESS_DB_HOST=db -e WORDPRESS_DB_NAME=site -e WORDPRESS_DB_USER=site \
    -e WORDPRESS_DB_PASSWORD_FILE=/run/secrets/user "$image" >/dev/null
installer=http://127.0.0.1:8080/wp-admin/install.php
protected() {
    [ "$(curl -qs --noproxy '*' --max-time 5 -o /dev/null -w '%{http_code}' "$installer")" = 401 ]
}
await_service 60 protected
printf 'user = "setup:%s"\n' "$(cat "$base/setup")" | http_ok --config - "$installer"
"#
    )
);

const NEXTCLOUD: &str = stack!(
    "nextcloud",
    "8081",
    "docker.io/library/nextcloud@sha256:8c1f902eaa3790823facb734357a6697d606ef483a19a9db2b4999635085cfe1",
    database!(
        r#"
secret admin
docker run -d --name "$app" --network "$app" --restart "$policy" \
    -p 127.0.0.1:8081:80 -v "$data:/var/www/html" \
    -v "$base/db-user:/run/secrets/user:ro" -v "$base/admin:/run/secrets/admin:ro" \
    -e MYSQL_HOST=db -e MYSQL_DATABASE=site -e MYSQL_USER=site \
    -e MYSQL_PASSWORD_FILE=/run/secrets/user -e NEXTCLOUD_ADMIN_USER=admin \
    -e NEXTCLOUD_ADMIN_PASSWORD_FILE=/run/secrets/admin \
    -e 'NEXTCLOUD_TRUSTED_DOMAINS=127.0.0.1 localhost' "$image" >/dev/null
installed() {
    curl -qfs --noproxy '*' --max-time 5 http://127.0.0.1:8081/status.php |
        grep -Eq '"installed"[[:space:]]*:[[:space:]]*true'
}
await_service 120 installed
"#
    )
);

const GRAFANA: &str = stack!(
    "grafana",
    "3000",
    "docker.io/grafana/grafana@sha256:5733544633c2af3000acf7cb689848aaa9a87f8562d15e3f27b3f0f1341263a7",
    r#"
secret admin
chmod 0444 "$base/admin"
docker run -d --name "$app" --network "$app" --restart "$policy" \
    -p 127.0.0.1:3000:3000 -v "$data:/var/lib/grafana" \
    -v "$base/admin:/run/secrets/admin:ro" \
    -e GF_SECURITY_ADMIN_PASSWORD__FILE=/run/secrets/admin "$image" >/dev/null
await_service 60 http_ok http://127.0.0.1:3000/api/health
"#
);

const PROMETHEUS: &str = stack!(
    "prometheus",
    "9090",
    "docker.io/prom/prometheus@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c",
    r#"
docker run -d --name "$app" --network "$app" --restart "$policy" \
    -p 127.0.0.1:9090:9090 -v "$data:/prometheus" "$image" >/dev/null
await_service 60 http_ok http://127.0.0.1:9090/-/ready
"#
);

const GITLAB: &str = concat!(
    r#"
fqdn=$(hostname -f)
case "$fqdn" in ''|*[!a-zA-Z0-9.-]*|*.local|*.localhost|*.invalid) exit 1 ;; esac
test "$(printf '%s' "$fqdn" | wc -c)" -le 253
printf '%s\n' "$fqdn" | LC_ALL=C grep -Eq '^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$'
"#,
    stack!(
        "gitlab",
        "8929",
        "docker.io/gitlab/gitlab-ce@sha256:ee679d1bf127f7494bf39b8028193b4fab2dc71705856c19fc6f78ef94fc3716",
        r#"
config=$(volume config)
logs=$(volume logs)
docker run -d --name "$app" --network "$app" --restart "$policy" \
    --hostname "$fqdn" --shm-size 256m -p 127.0.0.1:8929:8929 \
    -e "GITLAB_OMNIBUS_CONFIG=external_url 'https://$fqdn'; letsencrypt['enable'] = false; gitlab_rails['nginx']['listen_https'] = false; gitlab_rails['nginx']['listen_port'] = 8929" \
    -v "$data:/var/opt/gitlab" -v "$config:/etc/gitlab" -v "$logs:/var/log/gitlab" "$image" >/dev/null
ready() {
    test "$(docker inspect --format '{{.State.Health.Status}}' "$app")" = healthy &&
        http_ok --resolve "$fqdn:443:127.0.0.1" "https://$fqdn/users/sign_in"
}
await_service 300 ready
"#
    )
);

pub(super) fn script(id: &str) -> Option<&'static str> {
    match id {
        "wordpress" => Some(WORDPRESS),
        "nextcloud" => Some(NEXTCLOUD),
        "gitlab" => Some(GITLAB),
        "grafana" => Some(GRAFANA),
        "prometheus" => Some(PROMETHEUS),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webapps_pin_images_and_keep_guest_ports_local() {
        for app in ENTRIES {
            let body = script(app.id).unwrap();
            assert!(body.contains("docker_install"));
            assert!(body.contains("test ! -L \"$base\""));
            assert!(body.contains("await_service "));
            assert!(!body.contains("docker rm"));
            assert!(!body.contains("docker.sock"));
            assert!(!app.retry_safe);
            for line in body.lines().filter(|line| line.contains("docker.io/")) {
                let (_, digest) = line.split_once("@sha256:").unwrap();
                assert_eq!(digest.len(), 64);
                assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
            }
            let port = app.ports[0].split('/').next().unwrap();
            assert!(body.contains(&format!("-p 127.0.0.1:{port}:")));
            assert_eq!(body.matches("-p ").count(), 1);
        }
    }
}
