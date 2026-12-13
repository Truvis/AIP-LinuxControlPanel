#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The second apps lab (Debian or Ubuntu): the servers Apps › Activity's second round reads, with a
# little data and steady traffic, in a sweep container (sweep-boot.sh as PID 1):
#   Exim (Debian's default mail server; mail to a closed relay port stays queued), Samba (share
#   "lab" with user labuser, smbclient connected), Varnish :6081 in front of nginx :80, RabbitMQ
#   (management plugin, queue "lab.jobs" with messages waiting), CUPS (printer "lab" at an
#   address that answers nothing, so jobs wait), PHP-FPM behind nginx (its status page off: the
#   panel offers it).
#   sh apps-lab2.sh
set -u
step() { echo "== $*"; }
export DEBIAN_FRONTEND=noninteractive
step install
apt-get update -q >/dev/null
pkgs="exim4-daemon-light samba smbclient varnish rabbitmq-server cups cups-client nginx php-fpm curl python3"
apt-get install -y -q --no-install-recommends $pkgs >/var/log/lab-install.log 2>&1 ||
    for p in $pkgs; do apt-get install -y -q --no-install-recommends "$p" >>/var/log/lab-install.log 2>&1 || echo "MISSING $p"; done
FPM=$(basename /lib/systemd/system/php*-fpm.service .service)
FPM_POOL=$(ls /etc/php/*/fpm/pool.d/www.conf | head -1)
FPM_SOCK=$(sed -n 's/^listen *= *//p' "$FPM_POOL")

step "Exim: local delivery, everything else to a closed port (it queues)"
sed -i "s/^dc_eximconfig_configtype=.*/dc_eximconfig_configtype='smarthost'/; s/^dc_smarthost=.*/dc_smarthost='127.0.0.1::2526'/; s/^dc_local_interfaces=.*/dc_local_interfaces='127.0.0.1'/" /etc/exim4/update-exim4.conf.conf
update-exim4.conf

step "Samba: share lab, user labuser"
mkdir -p /srv/lab && chmod 777 /srv/lab && echo hello > /srv/lab/hello.txt
cat >>/etc/samba/smb.conf <<'SMB'
[lab]
   path = /srv/lab
   read only = no
   guest ok = no
SMB
id labuser >/dev/null 2>&1 || useradd -M -s /usr/sbin/nologin labuser
printf 'labpass\nlabpass\n' | smbpasswd -s -a labuser >/dev/null

step "nginx with PHP-FPM, Varnish :6081 in front"
mkdir -p /var/www/lab && echo '<?php echo "lab ", PHP_VERSION;' >/var/www/lab/info.php && echo lab >/var/www/lab/index.html
cat >/etc/nginx/conf.d/lab.conf <<NGX
server {
    listen 80 default_server;
    root /var/www/lab;
    index index.html;
    location ~ \.php\$ { fastcgi_pass unix:$FPM_SOCK; fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name; include fastcgi_params; }
}
NGX
rm -f /etc/nginx/sites-enabled/default
sed -i 's/^backend default {/backend default {/; s/\.port = "8080";/.port = "80";/' /etc/varnish/default.vcl

step "CUPS: printer lab at an address that answers nothing"
systemctl enable -q --now cups 2>/dev/null
sleep 2
lpadmin -p lab -E -v ipp://127.0.0.1:9/ipp/print -m everywhere 2>/dev/null || lpadmin -p lab -E -v ipp://127.0.0.1:9/ipp/print 2>/dev/null
cupsenable lab 2>/dev/null; cupsaccept lab 2>/dev/null

step "RabbitMQ: management plugin, queue lab.jobs"
rabbitmq-plugins enable -q rabbitmq_management >/dev/null 2>&1

step "the traffic"
cat >/usr/local/bin/lab-traffic2 <<'TR'
#!/bin/sh
n=0
while :; do
    n=$((n + 1))
    curl -s -o /dev/null http://127.0.0.1:6081/
    curl -s -o /dev/null http://127.0.0.1:6081/info.php
    curl -s -o /dev/null "http://127.0.0.1:6081/?n=$((n % 5))"
    [ $((n % 20)) = 1 ] && printf 'To: someone@example.net\nSubject: lab %s\n\nlab %s\n' "$n" "$n" | /usr/sbin/sendmail -t
    [ $((n % 15)) = 1 ] && smbclient //127.0.0.1/lab -U labuser%labpass -c 'ls' >/dev/null 2>&1
    [ $((n % 10)) = 1 ] && curl -s -u guest:guest -H 'content-type: application/json' -X POST http://127.0.0.1:15672/api/exchanges/%2F/amq.default/publish -d "{\"properties\":{},\"routing_key\":\"lab.jobs\",\"payload\":\"job $n\",\"payload_encoding\":\"string\"}" >/dev/null 2>&1
    [ $((n % 60)) = 1 ] && echo "page $n" | lp -d lab >/dev/null 2>&1
    sleep 1
done
TR
chmod 755 /usr/local/bin/lab-traffic2
cat >/etc/systemd/system/lab-traffic2.service <<'U'
[Unit]
Description=Steady traffic to the second apps lab
After=network.target
[Service]
ExecStart=/usr/local/bin/lab-traffic2
Restart=always
U
# a client that stays connected to the share
cat >/etc/systemd/system/lab-smbclient.service <<'U'
[Unit]
Description=A client that stays connected to the lab share
After=smbd.service
[Service]
ExecStart=/bin/sh -c 'while :; do (sleep 600; echo quit) | smbclient //127.0.0.1/lab -U labuser%%labpass >/dev/null 2>&1; done'
Restart=always
U

step start
systemctl daemon-reload
for u in exim4 smbd nmbd nginx $FPM varnish rabbitmq-server cups; do
    systemctl enable -q $u 2>/dev/null
    systemctl restart $u 2>/dev/null || echo "FAILED: $u ($(systemctl is-active $u))"
done
sleep 5
# the queue and its first messages, through the management API
curl -s -u guest:guest -H 'content-type: application/json' -X PUT http://127.0.0.1:15672/api/queues/%2F/lab.jobs -d '{"durable":true}' >/dev/null
systemctl enable -q --now lab-traffic2 lab-smbclient
sleep 5
systemctl --no-pager --plain list-units --type=service --state=failed
echo "lab2-done"
