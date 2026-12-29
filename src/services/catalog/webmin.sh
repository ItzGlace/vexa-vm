# Webmin's Debian package starts the daemon from postinst. Require systemd
# and hold the initial start until the TLS and loopback settings are in place.
exclude_package webmin
test "$(cat /proc/1/comm)" = systemd
test "$(systemctl show webmin.service -p LoadState --value)" = not-found
install_packages ca-certificates curl iproute2 perl libnet-ssleay-perl openssl \
    libauthen-pam-perl libpam-runtime libio-pty-perl unzip shared-mime-info tar \
    libdigest-sha-perl libdigest-md5-perl gzip
workdir=$(mktemp -d /var/tmp/vexa-webmin.XXXXXXXX)
trap 'rm -f "$workdir/webmin.deb"; rmdir "$workdir"' EXIT
curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
    --max-time 180 --max-filesize 25780842 -o "$workdir/webmin.deb" \
    https://github.com/webmin/webmin/releases/download/2.690/webmin_2.690_all.deb
printf '%s  %s\n' e934d63078c7b60e60e5cda73a4545b1198f8a21a3b62960d4b989fabf65ae33 \
    "$workdir/webmin.deb" | sha256sum --check --strict -
test "$(dpkg-deb -f "$workdir/webmin.deb" Version)" = 2.690
test "$(dpkg-deb -f "$workdir/webmin.deb" Package)" = webmin

# On an interrupted install this guard remains in place for administrator review.
guard=/etc/systemd/system/webmin.service.d
(
    umask 022
    mkdir "$guard"
    printf '%s\n' '[Unit]' 'ConditionPathExists=/etc/webmin/.vexa-ready' > "$guard/10-vexa-install.conf"
    systemctl daemon-reload
    # Install the verified local package, never a substituted APT candidate.
    allow=127.0.0.1 listen=0 WEBMIN_PORT=10000 dpkg --install "$workdir/webmin.deb"
)
config=/etc/webmin/miniserv.conf
grep -qxF 'ssl=1' "$config"
grep -qxF 'allow=127.0.0.1' "$config"
grep -qxF 'listen=0' "$config"
printf '%s\n' 'bind=127.0.0.1' >> "$config"
rm "$guard/10-vexa-install.conf"
rmdir "$guard"
systemctl daemon-reload
if [ "$start_on_boot" = 0 ]; then
    systemctl disable webmin
fi
systemctl start webmin
# MiniServ can fall back to binding all addresses. Verify the actual socket.
for attempt in 1 2 3 4 5; do
    if [ "$(ss -H -lnt 'sport = :10000' | awk '{print $4}')" = 127.0.0.1:10000 ]; then
        service_ready webmin
        exit 0
    fi
    sleep 1
done
systemctl disable --now webmin
exit 67
