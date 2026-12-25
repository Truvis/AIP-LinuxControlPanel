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
etc() { (cd /etc && find . -xdev \( -type f -exec sha256sum {} + \) -o -type l -printf '%p -> %l\n' -o -type d -printf '%p/\n' | grep -v 'resolv.conf\|ssh_host_\|\./\(passwd\|shadow\|group\|gshadow\|subuid\|subgid\)-\{0,1\}$\|adjtime\|\.updated\|ld.so.cache\|crypto-policies/state/CURRENT.pol' | sort); }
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
        # what a login shell of somebody gets, not what the file says (Arch's su has a stack of its own, without
        # pam_umask: only a console or SSH login gets it there)
        login.UMASK)
            id setadm >/dev/null 2>&1 && grep -q pam_umask /etc/pam.d/common-session /etc/pam.d/postlogin 2>/dev/null && { got=$(su -l setadm -c umask </dev/null 2>/dev/null); case $got in *27|*07) ;; *) bad "UMASK $new, and setadm's shell has $got"; continue ;; esac; } ;;
        resolved.DNS) systemctl is-active --quiet systemd-resolved && { resolvectl dns 2>/dev/null | grep -q "^Global: $new\$" || { bad "systemd-resolved has $(resolvectl dns 2>&1 | head -n1)"; continue; }; } ;;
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

# two in one file, and the change that made the file is rolled back: the other one stays, then the file goes
if [ -n "$(value logind.HandleLidSwitch)" ]; then
    f=/etc/systemd/logind.conf.d/60-ctrlpanel.conf
    latest() { "$CP" history --json | sed -n 's/^    "id": "\(.*\)",$/\1/p' | head -n1; }
    "$CP" settings set logind.HandleLidSwitch ignore --yes > /tmp/set.out 2>&1; one=$(latest)
    "$CP" settings set logind.IdleActionSec 25min --yes >> /tmp/set.out 2>&1; two=$(latest)
    "$CP" rollback "$one" --dry-run >> /tmp/set.out 2>&1; "$CP" rollback "$one" --yes >> /tmp/set.out 2>&1
    { grep -q '^IdleActionSec=25min$' $f && ! grep -q HandleLid $f && grep -q 'what was edited since stays' /tmp/set.out; } && ok "a rollback leaves the setting that came later" || bad "a rollback leaves the setting that came later"
    "$CP" rollback "$two" --yes > /tmp/set.out 2>&1 && [ ! -e $f ] && ok "and the last one takes the file along" || bad "and the last one takes the file along"
    # edited in the same line since: overwritten, and kept
    "$CP" settings set logind.HandleLidSwitch ignore --yes > /tmp/set.out 2>&1; one=$(latest)
    sed -i 's/ignore/lock/' $f
    if ! "$CP" rollback "$one" --yes > /tmp/set.out 2>&1 && [ ! -e $f ] && grep -q '^HandleLidSwitch=lock$' "/var/lib/ctrlpanel/changes/$one"/*.later && grep -q '! .*was edited since' /tmp/set.out; then ok "an edit that is lost is told, and kept"; else bad "an edit that is lost is told, and kept"; fi
    # taken back since: the rollback of the change that set it has nothing left to do, and the other one stays
    "$CP" settings set logind.HandleLidSwitch ignore --yes > /tmp/set.out 2>&1; one=$(latest)
    "$CP" settings set logind.IdleActionSec 25min --yes >> /tmp/set.out 2>&1; two=$(latest)
    "$CP" settings default logind.HandleLidSwitch --yes >> /tmp/set.out 2>&1; cp -p $f /tmp/set.logind
    if "$CP" rollback "$one" --yes >> /tmp/set.out 2>&1 && cmp -s $f /tmp/set.logind && grep -q 'nothing of this change is left there' /tmp/set.out; then ok "a rollback with nothing left to do changes nothing"; else bad "a rollback with nothing left to do changes nothing"; fi
    "$CP" rollback "$two" --yes > /tmp/set.out 2>&1; rm -f /tmp/set.logind
    # a setting somebody added to the file that is lost with it is kept as well, and one that was doubled isn't guessed
    "$CP" settings set logind.HandleLidSwitch ignore --yes > /tmp/set.out 2>&1; one=$(latest)
    printf 'IdleActionSec=25min\nHandleLidSwitch=ignore\n' >> $f
    if ! "$CP" rollback "$one" --yes > /tmp/set.out 2>&1 && [ ! -e $f ] && grep -q '^IdleActionSec=25min$' "/var/lib/ctrlpanel/changes/$one"/*.later; then ok "a line that is there twice: the file goes, and is kept"; else bad "a line that is there twice: the file goes, and is kept"; fi
    rmdir /etc/systemd/logind.conf.d 2>/dev/null
fi

# a key that root gave somebody and that was edited since goes with the rollback: it let its owner in, after
# "rolled back"
if id setadm >/dev/null 2>&1; then
    f=/home/setadm/.ssh/authorized_keys; cp -p $f /tmp/set.auth
    rm -f /tmp/set.key2*; ssh-keygen -q -t ed25519 -N '' -C contractor@x -f /tmp/set.key2; blob=$(cut -d' ' -f2 /tmp/set.key2.pub)
    "$CP" sshkey add setadm "$(cat /tmp/set.key2.pub)" --yes > /tmp/set.out 2>&1; one=$("$CP" history --json | sed -n 's/^    "id": "\(.*\)",$/\1/p' | head -n1)
    sed -i "s|^ssh-ed25519 $blob|from=\"10.0.0.0/8\" &|" $f; grep -q "^from.*$blob" $f || bad "the key wasn't edited"
    if ! "$CP" rollback "$one" --yes > /tmp/set.out 2>&1 && ! grep -q "$blob" $f && cmp -s $f /tmp/set.auth && grep -q "$blob" "/var/lib/ctrlpanel/changes/$one"/*.later; then ok "a key that was edited since is gone after the rollback"; else bad "a key that was edited since is gone after the rollback"; fi
    # two keys, each a change of its own: without the first, taken out before or by the rollback, the second still
    # lets its owner in (the file went to root)
    ssh-keygen -q -t ed25519 -N '' -C second@x -f /tmp/set.key3
    for how in there gone; do
        rm -rf /home/setadm/.ssh
        "$CP" sshkey add setadm "$(cat /tmp/set.key2.pub)" --yes > /tmp/set.out 2>&1; one=$("$CP" history --json | sed -n 's/^    "id": "\(.*\)",$/\1/p' | head -n1)
        "$CP" sshkey add setadm "$(cat /tmp/set.key3.pub)" --yes >> /tmp/set.out 2>&1
        [ $how = there ] || sed -i '/ contractor@x$/d' $f
        if "$CP" rollback "$one" --yes >> /tmp/set.out 2>&1 && cmp -s $f /tmp/set.key3.pub && [ "$(stat -c %U /home/setadm/.ssh $f | tr '\n' ' ')" = 'setadm setadm ' ]; then ok "the first of two keys rolled back ($how): the second stays its owner's"; else bad "the first of two keys rolled back ($how): the second stays its owner's"; fi
    done
    cp -p /tmp/set.auth $f; chown setadm: $f
    rm -f /tmp/set.key2* /tmp/set.key3* /tmp/set.auth
fi

# ten restarts of the journal in a row and their rollbacks: systemd refuses the sixth within ten seconds, and
# until that is noticed the journal and its sockets are down; what talks to them (dbus-broker) stays confused.
# The journal can't tell of it, so systemd is asked all the time
if [ -n "$(value journald.SystemMaxUse)" ] && systemctl is-active --quiet systemd-journald; then
    ( while :; do systemctl show -p Result --value systemd-journald.service systemd-journald.socket; sleep 0.02; done ) > /tmp/set.res 2>/dev/null & poll=$!
    for i in 1 2 3 4 5 6 7 8 9 10; do "$CP" settings set journald.SystemMaxUse 3${i}0M --yes && "$CP" rollback latest --yes; done > /tmp/set.out 2>&1 </dev/null
    kill $poll; wait $poll 2>/dev/null; n=$(grep -c '^rolled back$' /tmp/set.out)
    [ "$n" = 10 ] && ! grep -q start-limit /tmp/set.res && ok "ten quick changes of the journal and their rollbacks: no start limit" || bad "ten quick changes of the journal: $n rolled back, start limit met $(grep -c start-limit /tmp/set.res) times"
    rm -f /tmp/set.res
    if systemctl is-active --quiet systemd-logind; then
        timeout 3 busctl call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ListSessions > /tmp/set.out 2>&1 && ok "logind answers at once after that" || bad "logind doesn't answer after that"
    fi
fi

# a file that apt reads after the panel's usual one, as the README of unattended-upgrades recommends it
if [ -n "$(value apt.Automatic-Reboot)" ]; then
    f=/etc/apt/apt.conf.d/52unattended-upgrades-local
    echo 'Unattended-Upgrade::Automatic-Reboot "true";' > $f
    "$CP" settings set apt.Automatic-Reboot false --yes > /tmp/set.out 2>&1 && apt-config dump Unattended-Upgrade::Automatic-Reboot | grep -q '"false"' && ok "apt: the panel's value wins over a later file" || bad "apt: the panel's value wins over a later file"
    "$CP" rollback latest --yes > /tmp/set.out 2>&1
    echo 'Unattended-Upgrade::Automatic-Reboot "true";' > /etc/apt/apt.conf
    "$CP" settings set apt.Automatic-Reboot false --yes > /tmp/set.out 2>&1 && bad "apt.conf wins, and the value was called applied" || { grep -q '/etc/apt/apt.conf sets' /tmp/set.out && ok "apt.conf wins over every file: refused" || bad "apt.conf wins over every file: refused"; }
    rm -f $f /etc/apt/apt.conf
fi

# an option on the module's line in PAM wins over its settings file
if [ -n "$(value pwquality.minlen)" ]; then
    f=$(grep -l pam_pwquality.so /etc/pam.d/common-password /etc/pam.d/system-auth 2>/dev/null | head -n1); cp -aL "$f" /tmp/set.pam
    sed -i --follow-symlinks 's/\(pam_pwquality.so.*\)/\1 minlen=9/' "$f"
    [ "$(value pwquality.minlen)" = 9 ] && ! "$CP" settings set pwquality.minlen 20 --yes > /tmp/set.out 2>&1 && grep -q "$f:" /tmp/set.out && ok "a value on PAM's line is shown, and not written past" || bad "a value on PAM's line is shown, and not written past"
    cat /tmp/set.pam > "$f"; rm -f /tmp/set.pam
fi

# a umask that the shells read after anything the panel writes: that one is shown, and not written past
if [ -n "$(value login.UMASK)" ]; then
    cp -p /etc/profile /tmp/set.profile; echo 'umask 022' >> /etc/profile
    [ "$(value login.UMASK)" = 022 ] && ! "$CP" settings set login.UMASK 077 --yes > /tmp/set.out 2>&1 && grep -q '/etc/profile:[0-9]* sets' /tmp/set.out && ok "a umask at the end of /etc/profile is shown, and not written past" || bad "a umask at the end of /etc/profile is shown, and not written past"
    # root's own there is no other for everybody else: it depends, and the setting reaches the others
    cp -p /tmp/set.profile /etc/profile; printf 'if [ "$(id -u)" = 0 ]; then\n    umask 077\nfi\n' >> /etc/profile
    was=$(su -l setadm -c umask </dev/null 2>/dev/null)
    case $(value login.UMASK) in *' or 077') "$CP" settings show login.UMASK > /tmp/set.out 2>&1; grep -q 'it depends: /etc/profile:[0-9]* sets 077' /tmp/set.out && ok "root's own umask in /etc/profile is not everybody's" || bad "root's own umask in /etc/profile is not everybody's" ;; *) bad "root's own umask in /etc/profile: $(value login.UMASK)" ;; esac
    "$CP" settings set login.UMASK 027 --yes > /tmp/set.out 2>&1 || bad "UMASK can't be set beside root's own"
    if id setadm >/dev/null 2>&1 && grep -q pam_umask /etc/pam.d/common-session /etc/pam.d/postlogin 2>/dev/null; then
        case $(su -l setadm -c umask </dev/null 2>/dev/null) in *27|*07) ok "and people get the one that is set (before: $was)" ;; *) bad "UMASK 027, and setadm has $(su -l setadm -c umask </dev/null 2>/dev/null)" ;; esac
    fi
    "$CP" rollback latest --yes > /tmp/set.out 2>&1
    cp -p /tmp/set.profile /etc/profile; rm -f /tmp/set.profile
    # a script that made the panel write a file of its own, and is gone: that file goes with the setting
    echo 'umask 027' > /etc/profile.d/50-set.sh; "$CP" settings set login.UMASK 022 --yes > /tmp/set.out 2>&1; rm -f /etc/profile.d/50-set.sh
    "$CP" settings set login.UMASK 077 --yes >> /tmp/set.out 2>&1
    [ "$(value login.UMASK)" = 077 ] && grep -qx 'umask 077' /etc/profile.d/60-ctrlpanel-umask.sh && ok "the panel's own umask file follows the setting" || bad "the panel's own umask file follows the setting"
    "$CP" rollback latest --yes > /tmp/set.out 2>&1; "$CP" rollback latest --yes > /tmp/set.out 2>&1
fi

# a name after a server's address is a word that systemd before 246 (RHEL 8) skips, and no server was left
if [ -n "$(value resolved.DNS)" ] && [ "$(systemctl --version | sed -n '1s/^systemd \([0-9]*\).*/\1/p')" -lt 246 ]; then
    ! "$CP" settings set resolved.DNS '9.9.9.9#dns.quad9.net' --yes > /tmp/set.out 2>&1 && grep -q "doesn't know" /tmp/set.out && ok "a DNS server with a name is refused here" || bad "a DNS server with a name is refused here"
fi

# not kept: the safety timer or the panel undoes it
if [ -n "$(value sshd.PermitRootLogin)" ]; then
    old=$(value sshd.PasswordAuthentication); new=$([ "$old" = yes ] && echo no || echo yes)
    "$CP" settings set sshd.MaxSessions 0 --dry-run > /tmp/set.out 2>&1; grep -q '180s to confirm' /tmp/set.out && grep -q 'nobody gets a shell' /tmp/set.out && ok "MaxSessions 0 has to be confirmed" || bad "MaxSessions 0 has to be confirmed"
    echo no | "$CP" settings set sshd.PasswordAuthentication $new --yes > /tmp/set.out 2>&1 && bad "a refused change ended well" || { [ "$(value sshd.PasswordAuthentication)" = "$old" ] && ok "not kept: undone" || bad "not kept, and still there"; }
fi

# where sshd's socket listens, sshd is restarted for a change, not reloaded: eight changes in a few seconds,
# each kept and rolled back, meet systemd's start limit, and the server has to answer all the same
if systemctl cat ssh.socket >/dev/null 2>&1 && [ -n "$(value sshd.MaxAuthTries)" ]; then
    was=$(systemctl is-enabled ssh.socket 2>/dev/null) act=$(systemctl is-active ssh.socket) sact=$(systemctl is-active ssh.service)
    systemctl stop ssh.service 2>/dev/null; systemctl start ssh.socket ssh.service; sleep 11
    for i in 2 3 4 5; do echo keep | "$CP" settings set sshd.MaxAuthTries $i --yes; "$CP" rollback latest --yes </dev/null; done > /tmp/set.out 2>&1
    python3 -c 'import socket,sys; sys.exit(not socket.create_connection(("127.0.0.1", 22), 5).recv(40).startswith(b"SSH-"))' 2>>/tmp/set.out && ok "eight quick changes with the socket listening: SSH still answers" || bad "eight quick changes with the socket listening: SSH is down"
    systemctl reset-failed ssh.service ssh.socket 2>/dev/null
    [ "$sact" = active ] && systemctl start ssh.service || systemctl stop ssh.service 2>/dev/null
    [ "$act" = active ] && systemctl start ssh.socket || systemctl stop ssh.socket
    [ "$sact" = active ] && [ "$(systemctl is-active ssh.service)" != active ] && systemctl start ssh.service
    sleep 1
fi

# an SSH server that has failed stays among the failed units: a change doesn't start it, and wiped its mark
if [ -n "$(value sshd.LogLevel)" ]; then
    u=$(for u in ssh sshd; do [ "$(systemctl show -p LoadState --value $u.service)" = loaded ] && echo $u && break; done)
    sact=$(systemctl is-active $u.service) act=$(systemctl is-active $u.socket)
    mkdir -p /run/systemd/system/$u.service.d; printf '[Service]\nExecStartPre=\nExecStart=\nExecStart=/bin/false\nRestart=no\nType=simple\n' > /run/systemd/system/$u.service.d/set.conf
    systemctl daemon-reload; systemctl stop $u.socket 2>/dev/null; systemctl restart $u.service 2>/dev/null; sleep 1
    [ "$(systemctl is-active $u.service)" = failed ] || bad "$u.service didn't fail: $(systemctl is-active $u.service)"
    "$CP" settings set sshd.LogLevel VERBOSE --yes > /tmp/set.out 2>&1; "$CP" rollback latest --yes >> /tmp/set.out 2>&1
    [ "$(systemctl is-active $u.service)" = failed ] && ok "$u.service had failed, and still says so" || bad "$u.service had failed, and is $(systemctl is-active $u.service) now"
    rm -rf /run/systemd/system/$u.service.d; systemctl daemon-reload; systemctl reset-failed $u.service 2>/dev/null
    [ "$act" = active ] && systemctl start $u.socket; [ "$sact" = active ] && systemctl start $u.service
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
