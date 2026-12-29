use super::{BTreeMap, Field, Manifest};

const PACKAGE: Manifest = Manifest {
    id: "",
    name: "",
    description: "",
    category: "Web servers",
    version: "Guest distribution",
    license: "",
    source: "",
    access: "",
    status: "Debian 12/13 or Ubuntu 22.04/24.04 amd64 with systemd and signed APT sources.",
    min_vcpus: 1,
    min_memory_mib: 1024,
    min_disk_gib: 8,
    ports: &[],
    oses: &["debian", "ubuntu"],
    fields: &[Field {
        name: "startup",
        label: "Service startup",
        default: "Package default",
        options: &["Package default", "Enable at boot"],
        help: "Use the package's startup policy or explicitly enable the service on boot.",
    }],
    installable: true,
    control_panel: false,
    retry_safe: true,
};

const DOCKER: Manifest = Manifest {
    id: "docker",
    name: "Docker Engine",
    description: "Run container workloads using Docker CE and its local Unix socket.",
    category: "Containers",
    version: "29.10.2 (fresh install)",
    license: "Apache-2.0",
    source: "https://docs.docker.com/engine/install/debian/",
    access: "Run sudo docker info over SSH. Membership in the docker group grants guest root access.",
    status:
        "Requires a clean guest or a local Docker Engine 28 or newer. Uses Docker's signed APT repository.",
    fields: &[],
    min_memory_mib: 2048,
    min_disk_gib: 16,
    ..PACKAGE
};

pub(super) const ENTRIES: &[Manifest] = &[
    DOCKER,
    Manifest {
        id: "docker-compose",
        name: "Docker Compose",
        description: "Define multi-container services with the Compose CLI plugin and Docker CE.",
        version: "5.8.1 (fresh install)",
        source: "https://docs.docker.com/compose/install/linux/",
        access: "Run sudo docker compose version over SSH.",
        status: "Includes Docker CE on a clean guest. An existing Engine needs Docker's APT repository or an installed Compose plugin.",
        ..DOCKER
    },
    Manifest {
        id: "nginx",
        name: "Nginx",
        description: "HTTP server and reverse proxy. A fresh installation serves the default site on port 80.",
        license: "BSD-2-Clause",
        source: "https://nginx.org/en/linux_packages.html",
        ports: &["80/tcp"],
        access: "Check http://127.0.0.1/ in the guest. Configure TLS and access policy before publishing.",
        ..PACKAGE
    },
    Manifest {
        id: "apache",
        name: "Apache HTTP Server",
        description: "Modular HTTP server. A fresh installation serves the default site on port 80.",
        license: "Apache-2.0",
        source: "https://httpd.apache.org/docs/2.4/install.html",
        ports: &["80/tcp"],
        access: "Check http://127.0.0.1/ in the guest. Configure virtual hosts in /etc/apache2.",
        ..PACKAGE
    },
    Manifest {
        id: "php",
        name: "PHP",
        description: "Install a command-line runtime with optional FastCGI process management.",
        category: "Runtimes",
        license: "PHP License 3.01",
        source: "https://www.php.net/manual/en/install.unix.debian.php",
        access: "Run php --version in the guest. Connect the FPM Unix socket to your web server if selected.",
        fields: &[Field {
            name: "runtime",
            label: "PHP runtime",
            default: "CLI + FPM",
            options: &["CLI + FPM", "CLI only"],
            help: "FPM adds a web runtime. Configure your web server separately.",
        }],
        ..PACKAGE
    },
    Manifest {
        id: "mysql",
        name: "MySQL",
        description: "Ubuntu's native MySQL server with local administrative access.",
        category: "Databases",
        license: "GPL-2.0",
        source: "https://ubuntu.com/server/docs/how-to/databases/install-mysql/",
        access: "Run sudo mysql over SSH to create least-privilege application accounts.",
        status: "Ubuntu 22.04/24.04 amd64 only. MariaDB must be absent.",
        ports: &["3306/tcp"],
        min_memory_mib: 2048,
        min_disk_gib: 16,
        oses: &["ubuntu"],
        ..PACKAGE
    },
    Manifest {
        id: "mariadb",
        name: "MariaDB",
        description: "Relational database server with a MySQL-compatible protocol.",
        category: "Databases",
        license: "GPL-2.0",
        source: "https://mariadb.com/docs/server/server-management/install-and-upgrade-mariadb/installing-mariadb/binary-packages/installing-mariadb-deb-files",
        access: "Run sudo mariadb over SSH to create local application accounts.",
        ports: &["3306/tcp"],
        min_memory_mib: 2048,
        min_disk_gib: 16,
        ..PACKAGE
    },
    Manifest {
        id: "postgresql",
        name: "PostgreSQL",
        description: "Install the distribution PostgreSQL server and client, then verify local readiness.",
        category: "Databases",
        license: "PostgreSQL",
        source: "https://www.postgresql.org/download/linux/debian/",
        access: "Run sudo -u postgres psql in the guest. Create a separate role for each application.",
        ports: &["5432/tcp"],
        min_memory_mib: 2048,
        min_disk_gib: 16,
        ..PACKAGE
    },
    Manifest {
        id: "redis",
        name: "Redis",
        description: "In-memory key-value store and cache using the distribution's local defaults.",
        category: "Databases",
        license: "BSD-3-Clause (≤7.2) or AGPL-3.0 / RSALv2 / SSPLv1 (8.x)",
        source: "https://redis.io/docs/latest/operate/oss_and_stack/install/install-stack/apt/",
        access: "Use redis-cli over SSH. Keep port 6379 private and configure ACLs before remote use.",
        ports: &["6379/tcp"],
        ..PACKAGE
    },
    Manifest {
        id: "haproxy",
        name: "HAProxy",
        description: "Load-balancer binaries and configuration validation for HTTP and TCP services.",
        category: "Networking",
        license: "GPL-2.0 and LGPL-2.1",
        source: "https://haproxy.debian.net/",
        access: "Define frontends and backends in /etc/haproxy/haproxy.cfg before enabling the service.",
        fields: &[],
        ..PACKAGE
    },
];

pub(super) fn script(id: &str, options: &BTreeMap<String, String>) -> Option<&'static str> {
    Some(match id {
        "nginx" => "exclude_package apache2\ninstall_packages nginx\nnginx -t\nservice_ready nginx",
        "apache" => "exclude_package nginx\ninstall_packages apache2\napache2ctl configtest\nservice_ready apache2",
        "php" if options.get("runtime").is_some_and(|s| s == "CLI only") =>
            "install_packages php-cli\nphp --version",
        "php" => r#"install_packages php-cli php-fpm
php --version
fpm=$(dpkg-query -W -f='${Package}\n' 'php[0-9]*-fpm' | head -n 1)
test -n "$fpm"
systemctl is-active --quiet "$fpm""#,
        "mysql" => "test \"$ID\" = ubuntu\nexclude_package mariadb-server\ninstall_packages mysql-server\nservice_ready mysql",
        "mariadb" => "exclude_package mysql-server\ninstall_packages mariadb-server\nservice_ready mariadb",
        "postgresql" => "install_packages postgresql\nservice_ready postgresql\npg_isready",
        "redis" => "install_packages redis-server redis-tools\nservice_ready redis-server",
        "haproxy" => "install_packages haproxy\nhaproxy -c -f /etc/haproxy/haproxy.cfg",
        "docker" => "docker_install",
        "docker-compose" => "docker_install\ncompose_install",
        _ => return None,
    })
}
