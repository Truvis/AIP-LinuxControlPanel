#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# The system settings (Tuning › System settings, `ctrlpanel settings`) for real: every setting this
# system has is given another value, read back by the program it belongs to where one can say
# (sshd -T, apt-config, update-crypto-policies, systemd's own properties), and rolled back; then every
# file under /etc is as it was. Run as root in a disposable container or VM with systemd.
#
#   sh e2e-settings.sh /path/to/ctrlpanel
CP=${1:?usage: e2e-settings.sh CTRLPANEL}
pass=0; fail=0
ok() { pass=$((pass + 1)); echo "ok    $1"; }
bad() { fail=$((fail + 1)); echo "FAIL  $1"; [ -s /tmp/set.out ] && sed 's/^/      /' /tmp/set.out | tail -12; }
etc() { (cd /etc && find . -xdev \( -type f -exec sha256sum {} + \) -o -type l -printf '%p -> %l\n' -o -type d -printf '%p/\n' | grep -v 'resolv.conf\|ssh_host_\|\./\(passwd\|shadow\|group\|gshadow\|subuid\|subgid\)-\{0,1\}$\|adjtime\|\.updated\|ld.so.cache' | sort); }
value() { "$CP" settings show "$1" --json 2>/dev/null </dev/null | sed -n 's/^  "value": "\(.*\)",\{0,1\}$/\1/p'; }

# the services these settings belong to, each as systemd says it is: a change and its rollback, twice a
# second, meet systemd's start limit (five in ten seconds), and a server that isn't started again after
# that is a lockout which no configuration check notices
up() { for u in ssh sshd ssh.socket sshd.socket systemd-journald systemd-logind systemd-resolved systemd-timesyncd; do printf '%s=%s ' "$u" "$(systemctl is-active "$u" 2>/dev/null)"; done; }
ran=$(up)
etc > /tmp/set.before
# host keys (a server that never ran has none, and sshd -t then refuses any configuration), a key for
# root, so that password logins may be turned off, and an admin, so that root logins may
[ -f /etc/ssh/sshd_config ] && ssh-keygen -A >/dev/null
if [ -f /etc/ssh/sshd_config ] && [ ! -s /root/.ssh/authorized_keys ]; then
    mkdir -p -m 700 /root/.ssh; rm -f /tmp/set.key*
    ssh-keygen -q -t ed25519 -N '' -f /tmp/set.key && cp /tmp/set.key.pub /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys
fi
if [ -f /etc/ssh/sshd_config ] && ! id setadm >/dev/null 2>&1; then
    useradd -m -s /bin/bash setadm && echo 'setadm:Fj3-kq9Lw' | chpasswd
    mkdir -p -m 700 /home/setadm/.ssh && cp /root/.ssh/authorized_keys /home/setadm/.ssh/ && chown -R setadm: /home/setadm/.ssh
    echo 'setadm ALL=(ALL:ALL) ALL' > /etc/sudoers.d/setadm; chmod 440 /etc/sudoers.d/setadm
fi
since=$(date '+%Y-%m-%d %H:%M:%S')

"$CP" settings --all > /tmp/set.out 2>&1 && ok "the list: $(grep -c '^  ' /tmp/set.out) settings, $(grep -c 'not here' /tmp/set.out) not on this system" || bad "the list"
"$CP" settings --all --json > /tmp/set.json 2>/tmp/set.out && python3 -c 'import json; json.load(open("/tmp/set.json"))' 2>>/tmp/set.out && ok "as JSON" || bad "as JSON"

# another value for each: NAME VALUE. The list comes in on descriptor 3: a command in the loop that
# reads standard input would eat the rest of it
seen=0
while read -r name new <&3; do
    [ -n "$name" ] || continue
    seen=$((seen + 1))
    old=$(value "$name")
    if [ -z "$old" ]; then
        # not on this system: it says so, and changes nothing
        "$CP" settings set "$name" "$new" --yes > /tmp/set.out 2>&1 </dev/null && bad "$name isn't here, and was set" || ok "$name isn't on this system: $(tail -n1 /tmp/set.out | cut -c1-90)"
        continue
    fi
    if [ "$old" = "$new" ]; then
        # (a number: one more)
        case $new in *[!0-9]*) ;; *) new=$((new + 1)) ;; esac
        [ "$old" != "$new" ] || new=$(echo "$old" | sed 's/^no$/yes/; t; s/^yes$/no/; t; s/^ignore$/lock/; t; s/^persistent$/auto/; t; s/^allow-downgrade$/no/; t; s/^opportunistic$/no/; t; s/^none$/external/; t; s/^security$/default/; t; s/^45s$/50s/; t; s/^20min$/25min/')
    fi
    # the ones that can lock somebody out wait for "keep"
    if ! echo keep | "$CP" settings set "$name" "$new" --yes > /tmp/set.out 2>&1; then
        bad "$name $old -> $new"
        continue
    fi
    now=$(value "$name")
    if [ "$now" != "$new" ]; then
        bad "$name is $now after it was set to $new"
        continue
    fi
    # the program itself says so
    key=${name#*.}
    case $name in
        sshd.*)
            sshd=$(command -v sshd || echo /usr/sbin/sshd)
            "$sshd" -T 2>/dev/null | sed 's/without-password/prohibit-password/' | grep -ix "$key $new" >/dev/null || { bad "sshd -T doesn't report $key $new"; continue; } ;;
        apt.*) apt-config dump | grep -q "::$key \"$new\";" || { bad "apt-config doesn't report $key $new"; continue; } ;;
        crypto.*) [ "$(update-crypto-policies --show)" = "$new" ] || { bad "the policy is $(update-crypto-policies --show)"; continue; } ;;
        system.DefaultTimeoutStopSec) systemctl show -p DefaultTimeoutStopUSec | grep -q "=$new" || { bad "systemd has $(systemctl show -p DefaultTimeoutStopUSec)"; continue; } ;;
        system.DefaultTimeoutStartSec) systemctl show -p DefaultTimeoutStartUSec | grep -q '=2min' || { bad "systemd has $(systemctl show -p DefaultTimeoutStartUSec)"; continue; } ;;
        logind.IdleActionSec) sleep 0.3; busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager IdleActionUSec 2>/dev/null | grep -q ' 1200000000$' || { systemctl is-active --quiet systemd-logind && { bad "logind has $(busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager IdleActionUSec 2>&1)"; continue; }; } ;;
    esac
    [ "$(up)" = "$ran" ] || { bad "$name $new: a service isn't as it was: $(up)"; ran=$(up); }
    if "$CP" rollback latest --yes > /tmp/set.out 2>&1 </dev/null && [ "$(value "$name")" = "$old" ]; then
        ok "$name: $old -> $new -> $old"
        [ "$(up)" = "$ran" ] || { bad "$name rolled back: a service isn't as it was: $(up)"; ran=$(up); }
    else
        bad "$name: rolled back to $(value "$name"), not $old"
    fi
done 3<<'LIST'
sshd.PermitRootLogin no
sshd.PermitRootLogin forced-commands-only
sshd.PasswordAuthentication no
sshd.KbdInteractiveAuthentication yes
sshd.MaxAuthTries 4
sshd.LoginGraceTime 45
sshd.MaxSessions 7
sshd.ClientAliveInterval 300
sshd.ClientAliveCountMax 2
sshd.X11Forwarding yes
sshd.AllowTcpForwarding local
sshd.AllowAgentForwarding no
sshd.Banner /etc/issue
sshd.LogLevel VERBOSE
faillock.deny 5
faillock.unlock_time 900
pwquality.minlen 14
pwquality.difok 4
login.PASS_MAX_DAYS 365
login.PASS_MIN_DAYS 1
login.PASS_WARN_AGE 14
login.UMASK 027
journald.Storage persistent
journald.SystemMaxUse 300M
journald.MaxRetentionSec 1month
journald.ForwardToSyslog yes
logind.HandleLidSwitch ignore
logind.HandleLidSwitchExternalPower ignore
logind.HandlePowerKey ignore
logind.IdleAction lock
logind.IdleActionSec 20min
logind.KillUserProcesses yes
sleep.AllowSuspend no
sleep.AllowHibernation no
resolved.DNS 192.0.2.53 192.0.2.54
resolved.DNSOverTLS opportunistic
resolved.DNSSEC allow-downgrade
resolved.LLMNR no
resolved.MulticastDNS no
timesyncd.NTP 0.pool.ntp.org 192.0.2.123
coredump.Storage none
coredump.MaxUse 200M
system.DefaultTimeoutStopSec 45s
system.DefaultTimeoutStartSec 2min
system.RuntimeWatchdogSec 0
apt.Update-Package-Lists 7
apt.Unattended-Upgrade 7
apt.Automatic-Reboot true
apt.Automatic-Reboot-Time 03:30
apt.Remove-Unused-Dependencies true
dnf.apply_updates yes
dnf.upgrade_type security
dnf.reboot when-needed
crypto.policy LEGACY
LIST
want=$(sed -n '/^done 3<</,/^LIST$/p' "$0" | grep -c '^[a-z]*\.')
[ "$seen" -eq "$want" ] && ok "all $want lines of the list were tried" || bad "only $seen of $want lines of the list were tried"
# every setting this system lists is one the list above tries
python3 - "$0" > /tmp/set.out 2>&1 <<'PY' && ok "the list has every setting" || bad "the list has every setting"
import json, sys
tried = {l.split()[0] for l in open(sys.argv[1]) if l[:1].isalpha() and "." in l.split()[0]}
missing = [r["id"] for r in json.load(open("/tmp/set.json")) if r["id"] not in tried]
print("\n".join(missing))
sys.exit(bool(missing))
PY

# two in one file, one taken back, the other stays; then the last one out takes the file along
if [ -n "$(value logind.HandleLidSwitch)" ]; then
    f=/etc/systemd/logind.conf.d/60-ctrlpanel.conf
    "$CP" settings set logind.HandleLidSwitch ignore --yes > /tmp/set.out 2>&1; "$CP" settings set logind.IdleActionSec 25min --yes >> /tmp/set.out 2>&1
    "$CP" settings default logind.HandleLidSwitch --yes >> /tmp/set.out 2>&1
    { grep -q '^IdleActionSec=25min$' $f && ! grep -q HandleLid $f; } && ok "one of two is taken back" || bad "one of two is taken back"
    "$CP" settings default logind.IdleActionSec --yes > /tmp/set.out 2>&1 && [ ! -e $f ] && ok "the last one takes the file along" || bad "the last one takes the file along"
    rmdir /etc/systemd/logind.conf.d 2>/dev/null
fi

# not kept: the safety timer or the panel undoes it
if [ -n "$(value sshd.PermitRootLogin)" ]; then
    old=$(value sshd.PasswordAuthentication); new=$([ "$old" = yes ] && echo no || echo yes)
    echo no | "$CP" settings set sshd.PasswordAuthentication $new --yes > /tmp/set.out 2>&1 && bad "a refused change ended well" || { [ "$(value sshd.PasswordAuthentication)" = "$old" ] && ok "not kept: undone" || bad "not kept, and still there"; }
fi

# where sshd's socket listens, sshd is restarted for a change, not reloaded: eight changes in a few
# seconds meet systemd's start limit, and the server has to answer all the same
if systemctl cat ssh.socket >/dev/null 2>&1 && [ -n "$(value sshd.MaxAuthTries)" ]; then
    was=$(systemctl is-enabled ssh.socket 2>/dev/null) act=$(systemctl is-active ssh.socket) sact=$(systemctl is-active ssh.service)
    systemctl stop ssh.service 2>/dev/null; systemctl start ssh.socket ssh.service; sleep 11
    for i in 2 3 4 5; do "$CP" settings set sshd.MaxAuthTries $i --yes; "$CP" rollback latest --yes; done > /tmp/set.out 2>&1 </dev/null
    python3 -c 'import socket,sys; sys.exit(not socket.create_connection(("127.0.0.1", 22), 5).recv(40).startswith(b"SSH-"))' 2>>/tmp/set.out && ok "eight quick changes with the socket listening: SSH still answers" || bad "eight quick changes with the socket listening: SSH is down"
    systemctl reset-failed ssh.service ssh.socket 2>/dev/null
    [ "$sact" = active ] && systemctl start ssh.service || systemctl stop ssh.service 2>/dev/null
    [ "$act" = active ] && systemctl start ssh.socket || systemctl stop ssh.socket
    [ "$sact" = active ] && [ "$(systemctl is-active ssh.service)" != active ] && systemctl start ssh.service
    sleep 1
fi

# nothing a program calls unknown, no unit left failed, and /etc as before
if command -v journalctl >/dev/null; then
    journalctl --since "$since" --no-pager -q 2>/dev/null | grep -iE 'logind|journald|resolved|timesyncd|systemd\[1\]|coredump' | grep -iE 'unknown (key|lvalue|section)|failed to parse' > /tmp/set.out
    [ -s /tmp/set.out ] && bad "a program didn't understand something" || ok "no program complained about a value"
fi
[ "$(up)" = "$ran" ] && ok "every service runs as before: $ran" || bad "a service isn't as it was: $(up), before: $ran"
if [ -f /etc/ssh/sshd_config ] && id setadm >/dev/null 2>&1; then
    userdel -r setadm 2>/dev/null; rm -f /etc/sudoers.d/setadm
fi
if [ -f /tmp/set.key.pub ] && cmp -s /tmp/set.key.pub /root/.ssh/authorized_keys; then rm -f /root/.ssh/authorized_keys; fi
rm -f /tmp/set.key /tmp/set.key.pub
etc > /tmp/set.after
diff /tmp/set.before /tmp/set.after > /tmp/set.out && ok "/etc is as it was" || bad "/etc is as it was"
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
