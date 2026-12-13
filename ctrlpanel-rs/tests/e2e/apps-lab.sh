#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The apps lab: the servers Apps › Activity reads, each with a little data and steady traffic, in
# a sweep container (sweep-boot.sh: systemd as PID 1), for e2e-appstats.sh and appstats_ui.py.
# Each is set up the way its packages ship it, plus only what a test needs:
#   nginx :80 (no status page: the panel offers to add one), PHP-FPM behind it (/info.php, its
#   status page off), Apache :8080 (Debian's mod_status as shipped), HAProxy :8000 in front of both
#   (stats socket), Squid :3128, MariaDB (root by unix socket, database labdb), PostgreSQL (peer
#   login, pgbench's tables in labdb), Redis with requirepass (the panel must find it in
#   redis.conf), Memcached, Postfix (loopback only, mail to an unknown domain stays deferred),
#   Dovecot, Unbound :5353 (local zone lab.test, control socket), BIND :53 (zone lab.example),
#   fail2ban (sshd jail). lab-traffic.service sends each a request or two a second.
#   sh apps-lab.sh deb|rpm
set -u
fam=${1:-deb}
step() { echo "== $*"; }
need() { "$@" || echo "FAILED: $*"; }

step install
if [ "$fam" = deb ]; then
    export DEBIAN_FRONTEND=noninteractive
    printf 'postfix postfix/main_mailer_type select Internet Site\npostfix postfix/mailname string lab.example\n' | debconf-set-selections
    apt-get update -q >/dev/null
    pkgs="nginx apache2 haproxy php-fpm squid mariadb-server mariadb-client postgresql postgresql-contrib redis-server redis-tools memcached postfix bsd-mailx dovecot-imapd unbound bind9 bind9-dnsutils fail2ban apache2-utils curl python3"
    apt-get install -y -q --no-install-recommends $pkgs >/var/log/lab-install.log 2>&1 ||
        for p in $pkgs; do apt-get install -y -q --no-install-recommends "$p" >>/var/log/lab-install.log 2>&1 || echo "MISSING $p"; done
    APACHE=apache2 AP_CONF=/etc/apache2 FPM=$(basename /lib/systemd/system/php*-fpm.service .service)
    FPM_POOL=$(ls /etc/php/*/fpm/pool.d/www.conf | head -1) FPM_SOCK=unix:$(sed -n 's/^listen *= *//p' "$FPM_POOL")
    UNB_D=/etc/unbound/unbound.conf.d NAMED=named NAMED_LOCAL=/etc/bind/named.conf.local ZDIR=/var/lib/bind
    REDIS_CONF=/etc/redis/redis.conf REDIS=redis-server
else
    dnf -y -q install epel-release >/dev/null 2>&1 || dnf -y -q install "https://dl.fedoraproject.org/pub/epel/epel-release-latest-$(rpm -E %rhel).noarch.rpm" >/dev/null 2>&1
    pkgs="nginx httpd haproxy php-fpm squid mariadb-server postgresql-server postgresql-contrib redis memcached postfix s-nail dovecot unbound bind bind-utils fail2ban httpd-tools curl python3 nmap-ncat"
    dnf -y -q install $pkgs >/var/log/lab-install.log 2>&1 ||
        for p in $pkgs; do dnf -y -q install "$p" >>/var/log/lab-install.log 2>&1 || echo "MISSING $p"; done
    postgresql-setup --initdb >/dev/null 2>&1
    APACHE=httpd AP_CONF=/etc/httpd FPM=php-fpm FPM_POOL=/etc/php-fpm.d/www.conf FPM_SOCK=unix:/run/php-fpm/www.sock
    UNB_D=/etc/unbound/conf.d NAMED=named NAMED_LOCAL=/etc/named.lab.conf ZDIR=/var/named
    REDIS_CONF=$(ls /etc/redis/redis.conf /etc/redis.conf 2>/dev/null | head -1) REDIS=redis
fi

step "Apache on 8080"
if [ "$fam" = deb ]; then
    sed -i 's/^Listen 80$/Listen 8080/' $AP_CONF/ports.conf
    sed -i 's/<VirtualHost \*:80>/<VirtualHost *:8080>/' $AP_CONF/sites-available/000-default.conf
else
    sed -i 's/^Listen 80$/Listen 8080/' $AP_CONF/conf/httpd.conf
    echo '<html><body>lab</body></html>' >/var/www/html/index.html
fi

step "nginx with PHP-FPM"
mkdir -p /var/www/lab && echo '<?php echo "lab ", PHP_VERSION;' >/var/www/lab/info.php && echo '<html><body>lab nginx</body></html>' >/var/www/lab/index.html
cat >/etc/nginx/conf.d/lab.conf <<NGX
server {
    listen 80 default_server;
    root /var/www/lab;
    index index.html;
    location ~ \.php\$ { fastcgi_pass $FPM_SOCK; fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name; include fastcgi_params; }
}
NGX
rm -f /etc/nginx/sites-enabled/default
# RHEL's nginx.conf has its own default server on 80: this one takes its place
[ "$fam" = rpm ] && python3 - <<'PY'
import re
p = "/etc/nginx/nginx.conf"
s = open(p).read()
i = s.find("    server {")
if i >= 0:
    depth, j = 0, i
    while j < len(s):
        if s[j] == "{": depth += 1
        elif s[j] == "}":
            depth -= 1
            if depth == 0: break
        j += 1
    s = s[:i] + s[j + 1:]
    open(p, "w").write(s)
PY
[ "$fam" = rpm ] && sed -i 's/^user = apache/user = nginx/; s/^group = apache/group = nginx/; s/^listen.acl_users = .*/listen.acl_users = apache,nginx/' $FPM_POOL

step "HAProxy :8000 in front of both, with its stats socket"
HA_SOCK=/run/haproxy/admin.sock
cat >/etc/haproxy/haproxy.cfg <<HA
global
    log /dev/log local0
    stats socket $HA_SOCK mode 660 level admin
    stats timeout 30s
defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s
frontend lab
    bind 127.0.0.1:8000
    default_backend webs
backend webs
    balance roundrobin
    server nginx 127.0.0.1:80 check
    server apache 127.0.0.1:8080 check
HA
mkdir -p /etc/systemd/system/haproxy.service.d && printf '[Service]\nRuntimeDirectory=haproxy\n' >/etc/systemd/system/haproxy.service.d/lab.conf

step "MariaDB: labdb"
systemctl enable --now mariadb >/dev/null 2>&1
need mysql -e "CREATE DATABASE IF NOT EXISTS labdb; CREATE TABLE IF NOT EXISTS labdb.hits (id INT AUTO_INCREMENT PRIMARY KEY, at DATETIME)"

step "PostgreSQL: labdb with pgbench's tables"
systemctl enable --now postgresql >/dev/null 2>&1
sleep 3
runuser -u postgres -- psql -qc "CREATE DATABASE labdb" 2>/dev/null
need runuser -u postgres -- pgbench -q -i -s 1 labdb >/dev/null 2>&1

step "Redis with a password in its config"
[ -n "$REDIS_CONF" ] && { grep -q '^requirepass ' "$REDIS_CONF" || echo 'requirepass lab-redis-secret' >>"$REDIS_CONF"; }

step "Unbound :5353 with a local zone and its control socket"
mkdir -p $UNB_D
cat >$UNB_D/lab.conf <<UB
server:
    interface: 127.0.0.1@5353
    port: 5353
    do-not-query-localhost: no
    local-zone: "lab.test." static
    local-data: "www.lab.test. A 10.0.0.10"
remote-control:
    control-enable: yes
    control-interface: /run/unbound.ctl
UB
# RHEL's unbound.conf includes conf.d already (unquoted); add the include only where it doesn't
[ "$fam" = rpm ] && ! grep -q '^include: *"\?/etc/unbound/conf.d/\*.conf' /etc/unbound/unbound.conf && echo 'include: "/etc/unbound/conf.d/*.conf"' >>/etc/unbound/unbound.conf

step "BIND :53 with zone lab.example"
cat >$ZDIR/lab.example.zone <<ZONE
\$TTL 300
@   IN SOA ns.lab.example. admin.lab.example. (1 3600 600 86400 300)
    IN NS  ns.lab.example.
ns  IN A   127.0.0.1
www IN A   10.0.0.20
ZONE
echo "zone \"lab.example\" { type master; file \"$ZDIR/lab.example.zone\"; };" >$NAMED_LOCAL
if [ "$fam" = rpm ]; then
    grep -q named.lab.conf /etc/named.conf || echo 'include "/etc/named.lab.conf";' >>/etc/named.conf
    sed -i 's/listen-on port 53 { 127.0.0.1; };/listen-on port 53 { 127.0.0.1; };/' /etc/named.conf
    chown root:named $ZDIR/lab.example.zone
    # named-setup-rndc.service writes /etc/rndc.key (root:named 0640) when named starts
fi

step "Postfix: loopback only, relaying to a closed port so mail stays deferred"
postconf -e 'inet_interfaces = loopback-only' 'myhostname = lab.example' 'mydestination = lab.example, localhost' 'relayhost = [127.0.0.1]:2525' 2>/dev/null

step "Dovecot and Memcached on IPv4 loopback (a container may have no IPv6)"
mkdir -p /etc/dovecot/conf.d && echo 'listen = 127.0.0.1' >/etc/dovecot/conf.d/99-lab.conf
[ -f /etc/memcached.conf ] && sed -i 's/^-l .*/-l 127.0.0.1/' /etc/memcached.conf
[ -f /etc/sysconfig/memcached ] && sed -i 's/^OPTIONS=.*/OPTIONS="-l 127.0.0.1"/' /etc/sysconfig/memcached

step "fail2ban: the sshd jail on the journal"
mkdir -p /etc/fail2ban/jail.d && printf '[sshd]\nenabled = true\nbackend = systemd\n' >/etc/fail2ban/jail.d/lab.conf

step "the traffic"
cat >/usr/local/bin/lab-traffic <<'TR'
#!/bin/sh
# a request or two a second to each app; a mail to an unknown domain every 30 seconds
n=0
while :; do
    n=$((n + 1))
    curl -s -o /dev/null http://127.0.0.1/
    curl -s -o /dev/null http://127.0.0.1/info.php
    [ $((n % 3)) = 0 ] && curl -s -o /dev/null http://127.0.0.1/missing-$((n % 7))
    curl -s -o /dev/null http://127.0.0.1:8080/
    curl -s -o /dev/null http://127.0.0.1:8000/
    curl -s -o /dev/null -x http://127.0.0.1:3128 http://127.0.0.1/
    mysql labdb -e "INSERT INTO hits (at) VALUES (NOW()); SELECT COUNT(*) FROM hits" >/dev/null 2>&1
    runuser -u postgres -- psql -d labdb -Atqc "SELECT abalance FROM pgbench_accounts WHERE aid = $((n % 100000 + 1))" >/dev/null 2>&1
    REDISCLI_AUTH=lab-redis-secret redis-cli incr lab:hits >/dev/null 2>&1
    python3 -c 'import socket; s=socket.create_connection(("127.0.0.1",11211),1); s.sendall(b"set lab 0 0 1\r\n1\r\nget lab\r\nget nokey\r\n"); s.recv(4096); s.close()' 2>/dev/null
    dig +short @127.0.0.1 www.lab.example >/dev/null 2>&1
    dig +short @127.0.0.1 -p 5353 www.lab.test >/dev/null 2>&1
    [ $((n % 30)) = 1 ] && echo "lab $n" | mail -s "lab $n" someone@unreachable.invalid 2>/dev/null
    sleep 1
done
TR
chmod 755 /usr/local/bin/lab-traffic
cat >/etc/systemd/system/lab-traffic.service <<'U'
[Unit]
Description=Steady traffic to the apps lab
After=network.target
[Service]
ExecStart=/usr/local/bin/lab-traffic
Restart=always
U

step start
systemctl daemon-reload
for u in nginx $FPM $APACHE haproxy squid mariadb postgresql $REDIS memcached postfix dovecot unbound $NAMED fail2ban; do
    systemctl enable -q $u 2>/dev/null
    systemctl restart $u 2>/dev/null || echo "FAILED: $u ($(systemctl is-active $u))"
done
systemctl enable -q --now lab-traffic
sleep 5
systemctl --no-pager --plain list-units --type=service --state=failed
echo "lab-done"
