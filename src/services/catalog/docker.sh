
# Refuse to replace APT sources, keys, packages or a container runtime.
# The scoped signing key must match the reviewed copy byte for byte.
docker_source() (
    dir=$(mktemp -d /etc/apt/vexa-docker.XXXXXXXX)
    trap 'rm -f "$dir/key" "$dir/source" ; rmdir "$dir"' EXIT
    key=/etc/apt/keyrings/vexa-docker.asc
    repo=/etc/apt/sources.list.d/vexa-docker.sources
    test -d /etc/apt/keyrings || install -d -m 0755 /etc/apt/keyrings
    curl --proto '=https' --max-time 45 -fsS "https://download.docker.com/linux/$ID/gpg" -o "$dir/key"
    printf '%s  %s\n' 1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570 "$dir/key" | sha256sum -c -
    cat >"$dir/source" <<EOF
Types: deb
URIs: https://download.docker.com/linux/$ID
Suites: $suite
Components: stable
Architectures: amd64
Signed-By: $key
EOF
    chmod 0644 "$dir/key" "$dir/source"
    ln -T "$dir/key" "$key" || cmp -s "$dir/key" "$key"
    ln -T "$dir/source" "$repo" || cmp -s "$dir/source" "$repo"
)

docker_install() {
    unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
    export DOCKER_HOST=unix:///var/run/docker.sock
    docker_suffix="~$ID.$VERSION_ID~$suite"
    if command -v docker >/dev/null; then
        # Keep existing installations intact. Never point Docker at a remote host.
        test -S /var/run/docker.sock
        install_packages ca-certificates curl
    else
        for conflict in docker.io docker-compose docker-compose-v2 docker-doc podman-docker containerd runc; do
            exclude_package "$conflict"
        done
        install_packages ca-certificates curl
        docker_source
        install_packages "docker-ce=5:29.10.2-1$docker_suffix" "docker-ce-cli=5:29.10.2-1$docker_suffix" \
            "containerd.io=2.4.3-1$docker_suffix" "docker-buildx-plugin=0.39.1-1$docker_suffix" \
            "docker-compose-plugin=5.8.1-1$docker_suffix"
        systemctl is-active --quiet docker
    fi
    # Older engines can expose loopback-published ports on the local subnet.
    engine=$(docker version --format '{{.Server.Version}}')
    dpkg --compare-versions "$engine" ge 28.0.0
}

compose_install() {
    if ! docker compose version >/dev/null 2>&1; then
        install_packages "docker-compose-plugin=5.8.1-1$docker_suffix"
    fi
    docker compose version
}
