
# The database enforces mutual exclusion for panel jobs. Also detect common
# traces of software installed outside Vexa before changing the guest.
for marker in /etc/webmin /usr/share/webmin /usr/local/cpanel /usr/local/directadmin \
    /usr/local/CyberCP /usr/local/hestia /www/server/panel /home/clp /etc/x-ui \
    /usr/local/x-ui /root/vexa-portainer /data/coolify /var/www/pterodactyl \
    /etc/cgpanel /var/lib/cgpanel /opt/imonitor /usr/local/bin/imonitor; do
    if [ -e "$marker" ] || [ -L "$marker" ]; then exit 66; fi
done
if command -v docker >/dev/null; then
    test -S /var/run/docker.sock
    local_images=$(docker --host unix:///var/run/docker.sock ps -a --format '{{.Image}}')
    if printf '%s\n' "$local_images" | grep -Eiq 'portainer|coolify|pterodactyl|3x-ui'; then exit 66; fi
fi
