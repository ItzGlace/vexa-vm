# Included in the guest's QGA input. No host path, environment or shell is used.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C DEBIAN_FRONTEND=noninteractive
umask 077
test "$(id -u)" = 0
test -d /run/systemd/system
test "$(dpkg --print-architecture)" = amd64
ID=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')
VERSION_ID=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"')
case "$ID:$VERSION_ID" in
    debian:12) suite=bookworm ;;
    debian:13) suite=trixie ;;
    ubuntu:22.04) suite=jammy ;;
    ubuntu:24.04) suite=noble ;;
    *) exit 65 ;;
esac

start_on_boot=0
exclude_package() {
    if dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q ' installed$'; then
        exit 66
    fi
}

install_packages() (
    umask 022
    apt-get -o APT::Update::Error-Mode=any update
    apt-get -y --no-remove --no-upgrade -o DPkg::Lock::Timeout=120 \
        -o APT::Get::AllowUnauthenticated=false install "$@"
)

service_ready() {
    if [ "$start_on_boot" = 1 ]; then
        systemctl enable --now "$1"
    fi
    systemctl is-active --quiet "$1"
}
