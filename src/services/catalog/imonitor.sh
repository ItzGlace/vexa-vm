# Never let the vendor installer select its in-place upgrade path.
for marker in /etc/imonitor /opt/iranmonitor-node /usr/local/runtime \
    /var/www/imonitor /var/www/iranmonitor/node_runtime \
    /etc/init.d/imonitor /etc/init.d/iranmonitor-node; do
    if [ -e "$marker" ] || [ -L "$marker" ]; then exit 66; fi
done
for unit in imonitor.service iranmonitor-node.service; do
    test "$(systemctl show "$unit" -p LoadState --value)" = not-found
done
install_packages bash ca-certificates curl iproute2 sqlite3 unzip tar util-linux iputils-ping
listeners=$(ss -H -lnt 'sport = :6060')
test -z "$listeners"
stage=$(mktemp -d /var/tmp/vexa-imonitor.XXXXXXXX)
trap 'rm -f "$stage"/*.zip "$stage"/*.txt "$stage"/install.sh "$stage"/apt.conf; rmdir "$stage"' EXIT
cd "$stage"
base=https://github.com/iranmonitor/imonitor/releases/download/v2.2.0
digest=2ec1fb17bdafb0e5e683df38ceb7be9ddd4bebd5fb0b33ead8df254144d346d9
for file in install.sh sha256sums.txt latest-version.txt \
    imonitor-v2.2.0-linux-amd64.zip imonitor-bpf-v2.2.0-amd64.zip; do
    curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 180 \
        --max-filesize 134217728 "$base/$file" -o "$file"
done
# Both aliases are byte-identical in the pinned upstream manifest.
cp imonitor-v2.2.0-linux-amd64.zip imonitor-linux-amd64.zip
cp imonitor-bpf-v2.2.0-amd64.zip imonitor-bpf-amd64.zip
printf '%s  sha256sums.txt\n' "$digest" | sha256sum --check --strict -
sha256sum --check --strict sha256sums.txt
printf '%s\n' 'APT::Get::Remove "false";' 'APT::Get::AllowUnauthenticated "false";' > apt.conf
env -i PATH="$PATH" HOME=/root LC_ALL=C APT_CONFIG="$stage/apt.conf" \
    IMONITOR_LOCAL_RELEASE_DIR="$stage" IMONITOR_MANIFEST_SHA256="$digest" \
    IMONITOR_LISTEN_ADDR=127.0.0.1:6060 /bin/bash ./install.sh </dev/null
systemctl is-active --quiet imonitor.service
test "$(stat -c '%u:%a' /opt/imonitor/initial-password)" = 0:600
test "$(ss -H -lnt 'sport = :6060' | awk '{print $4}')" = 127.0.0.1:6060
curl -qfsS --noproxy '*' --max-time 5 http://127.0.0.1:6060/admin/login -o /dev/null
