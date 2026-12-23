# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Harmless triggers for the keys of ctrlpanel's audit sample sets, sourced by
# e2e-auditd-rules.sh in a test VM, as root. Each one does what an attacker's step looks like
# to the kernel (writes a file where persistence goes, sets a setuid bit on a copy of /bin/true,
# reads a credential file, runs a copy of /bin/true from /tmp) and undoes it at once. Nothing
# here exploits anything, downloads anything or changes a setting for good; a sysctl is written
# back with the value it already has. A trigger whose tool or place isn't on the machine returns
# 2 and is skipped. Most come from each rule's "test:" comment.
#   . audit-triggers.sh; triggers_for FILE; trigger KEY; cleanup_triggers

LAB_UID=1001
id cplab >/dev/null 2>&1 || useradd -u $LAB_UID -m -s /bin/sh cplab >/dev/null 2>&1
has() { command -v "$1" >/dev/null 2>&1; }
# a tool that is there and runs (a package unpacked without its libraries isn't)
runs() { "$@" >/dev/null 2>&1; }
# a person who logged in, acting as root (sudo keeps the login uid): auid 1001, euid 0
as_admin() { sh -c 'echo '$LAB_UID' > /proc/self/loginuid && exec "$@"' sh "$@"; }
# a person who logged in, as themselves: auid and uid 1001
as_user() { sh -c 'echo '$LAB_UID' > /proc/self/loginuid && exec setpriv --reuid='$LAB_UID' --regid='$LAB_UID' --clear-groups "$@"' sh "$@"; }
# a service started at boot: no login uid
# (203: the service couldn't start the program, as SELinux refuses a daemon running ssh on Fedora)
as_service() { has systemd-run || return 2; systemd-run --wait -q "$@" >/dev/null 2>&1; [ $? -eq 203 ] && return 2; return 0; }
# make a file in a folder that exists and take it away again
poke() { [ -d "$1" ] || return 2; touch "$1/ctrlpanel-test${2:-}" && rm -f "$1/ctrlpanel-test${2:-}"; }
# open an existing file for writing without changing it (touch opens with O_WRONLY|O_CREAT)
touchx() { [ -e "$1" ] || return 2; touch "$1"; }
# run a copy of /bin/true from a folder
run_from() { [ -d "$1" ] || return 2; cp /bin/true "$1/cp-x" && "$1/cp-x"; rm -f "$1/cp-x"; }

trigger() {
    # local: the caller keeps its own t (the time the trigger started) and the rest
    local t v j p l n d
    case $1 in
    cp_persist_cron) poke /etc/cron.d ;;
    cp_persist_at) has at || return 2; j=$(echo true | at now + 1 hour 2>&1 | awk '/^job/ {print $2}'); [ -n "$j" ] && atrm "$j" ;;
    cp_persist_systemd) poke /etc/systemd/system .timer ;;
    cp_persist_sd_generator) poke /usr/lib/systemd/system-generators ;;
    cp_persist_initd) poke "$(readlink -f /etc/init.d 2>/dev/null)" ;;
    cp_persist_rclocal) [ -e /etc/rc.local ] && return 2; touch /etc/rc.local && rm -f /etc/rc.local ;;
    cp_persist_ssh_cfg) poke /etc/ssh ;;
    cp_persist_ssh_keys) poke /root/.ssh ;;
    cp_persist_pam) poke /etc/pam.d ;;
    cp_persist_pam_mod) for d in /usr/lib64/security /usr/lib/x86_64-linux-gnu/security /usr/lib/security; do [ -d $d ] && [ ! -L $d ] && { poke $d; return; }; done; return 2 ;;
    cp_persist_ldpreload) [ -e /etc/ld.so.preload ] && return 2; touch /etc/ld.so.preload && rm -f /etc/ld.so.preload ;;
    cp_persist_ldconf) poke /etc/ld.so.conf.d .conf ;;
    cp_persist_shellrc) poke /etc/profile.d .sh ;;
    cp_persist_motd) poke /etc/update-motd.d ;;
    cp_persist_xdg) poke /etc/xdg/autostart .desktop ;;
    cp_persist_udev) poke /etc/udev/rules.d .rules ;;
    cp_persist_modconf) poke /etc/modprobe.d .conf ;;
    cp_persist_pkghook) poke /etc/apt/apt.conf.d || poke /etc/dnf/plugins .conf || poke /etc/pacman.d/hooks ;;
    cp_persist_logrotate) poke /etc/logrotate.d ;;
    cp_privesc_setuid) cp /bin/true /var/tmp/cp-suid && chmod u+s /var/tmp/cp-suid; rm -f /var/tmp/cp-suid ;;
    cp_privesc_fcaps) has setcap || return 2; cp /bin/true /var/tmp/cp-cap && setcap cap_net_raw+ep /var/tmp/cp-cap; rm -f /var/tmp/cp-cap ;;
    cp_privesc_sudoers) poke /etc/sudoers.d ;;
    cp_privesc_polkit) poke /etc/polkit-1/rules.d .rules ;;
    cp_privesc_identity) touchx /etc/subuid || touchx /etc/nsswitch.conf ;;
    cp_privesc_usermgmt) useradd --help >/dev/null ;;
    cp_privesc_suid_exec) as_user passwd --help >/dev/null 2>&1; true ;;
    cp_privesc_sudo_exec) has sudo || return 2; as_admin sudo -n true ;;
    cp_cred_shadow) as_admin cat /etc/shadow >/dev/null ;;
    cp_cred_ssh_hostkey) [ -e /etc/ssh/ssh_host_ed25519_key ] || return 2; as_admin cat /etc/ssh/ssh_host_ed25519_key >/dev/null ;;
    cp_cred_keyctl) has keyctl || return 2; as_admin keyctl show @u >/dev/null ;;
    cp_impair_audit_cfg) poke /etc/audit/rules.d .rules ;;
    cp_impair_audit_log) poke /var/log/audit ;;
    cp_impair_audit_tool) auditctl -s >/dev/null ;;
    cp_impair_log_delete) as_admin sh -c 'touch /var/log/cp-test && rm -f /var/log/cp-test' ;;
    cp_impair_logcfg) poke /etc/rsyslog.d .conf ;;
    cp_impair_history) [ -f /root/.bash_history ] || touch /root/.bash_history; cp /root/.bash_history /var/tmp/cp-h && truncate -s0 /root/.bash_history; cp /var/tmp/cp-h /root/.bash_history; rm -f /var/tmp/cp-h ;;
    cp_impair_chattr) has chattr || return 2; touch /var/tmp/cp-i && as_admin chattr +i /var/tmp/cp-i; chattr -i /var/tmp/cp-i; rm -f /var/tmp/cp-i ;;
    cp_impair_mac) poke /etc/apparmor.d || touchx /etc/selinux/config ;;
    cp_impair_bootcfg) touchx /etc/default/grub ;;
    cp_stealth_timestomp) touch /var/tmp/cp-ts && as_admin touch -d 2001-01-01 /var/tmp/cp-ts; rm -f /var/tmp/cp-ts ;;
    cp_stealth_ptrace) runs strace -V || return 2; sleep 20 & p=$!; as_admin timeout 2 strace -p $p >/dev/null 2>&1; kill $p 2>/dev/null; true ;;
    cp_stealth_execveat) has python3 || return 2; python3 -c 'import os; fd=os.open("/bin/true",os.O_RDONLY); os.execve(fd,["true"],{})' ;;
    cp_stealth_bindmount) mkdir -p /var/tmp/cp-a /var/tmp/cp-b && as_admin mount --bind /var/tmp/cp-a /var/tmp/cp-b && umount /var/tmp/cp-b; rmdir /var/tmp/cp-a /var/tmp/cp-b ;;
    cp_exec_tmp) run_from /var/tmp ;;
    cp_exec_devshm) run_from /dev/shm ;;
    cp_exec_ldso) for l in /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /usr/lib64/ld-linux-x86-64.so.2 /usr/lib/ld-linux-x86-64.so.2; do [ -x $l ] && [ ! -L $l ] && { $l /bin/true; return; }; done; return 2 ;;
    cp_disc_scanner) has nmap || return 2; nmap --version >/dev/null ;;
    cp_lateral_netcat) for n in nc.openbsd nc.traditional ncat socat; do has $n && { $n -h >/dev/null 2>&1; return 0; }; done; return 2 ;;
    cp_lateral_ssh_svc) has ssh || return 2; as_service -p User=daemon "$(readlink -f "$(command -v ssh)")" -V ;;
    cp_c2_ingress_svc) has curl || return 2; as_service -p User=daemon "$(readlink -f "$(command -v curl)")" --version ;;
    cp_c2_shell_connect) bash -c 'exec 3<>/dev/tcp/127.0.0.1/9; exec 3>&-' 2>/dev/null; true ;;
    cp_c2_packet_socket) has tcpdump || return 2; timeout 3 tcpdump -c1 -i lo >/dev/null 2>&1; true ;;
    cp_escape_docker_cli) has docker || return 2; as_user docker --version ;;
    cp_escape_userns) has unshare || return 2; as_user unshare -Ur true ;;
    cp_escape_setns | cp_escape_nsenter) has nsenter || return 2; as_admin nsenter -t 1 -m true ;;
    cp_escape_sysctl) v=$(cat /proc/sys/kernel/core_pattern); printf '%s\n' "$v" > /proc/sys/kernel/core_pattern ;;
    cp_rootkit_module) has modprobe || return 2; modinfo dummy >/dev/null 2>&1 || return 2; lsmod | grep -q '^dummy ' && return 2; modprobe dummy && modprobe -r dummy ;;
    cp_rootkit_module_tool) has modprobe || return 2; as_admin modprobe -n dummy ;;
    cp_rootkit_tracefs) t=/sys/kernel/tracing/kprobe_events; [ -w $t ] || return 2; echo 'p:cp_test do_sys_openat2' >> $t 2>/dev/null; echo '-:cp_test' >> $t 2>/dev/null; true ;;
    cp_rootkit_devmem) [ -e /dev/mem ] || return 2; dd if=/dev/mem of=/dev/null bs=1 count=1 2>/dev/null; true ;;
    cp_rootkit_signal) bash -c 'trap "" 64; kill -64 $$' ;;
    cp_impact_wipe_tool) has shred || return 2; echo x > /var/tmp/cp-sh && shred -u /var/tmp/cp-sh ;;
    cp_impact_backup_delete) [ -d /var/backups ] || return 2; as_admin sh -c 'touch /var/backups/cp-test && rm -f /var/backups/cp-test' ;;
    cp_impact_miner_tune) v=$(cat /proc/sys/vm/nr_hugepages); echo "$v" > /proc/sys/vm/nr_hugepages ;;
    cpb_persist_binwrite) poke /usr/local/bin ;;
    cpb_persist_systemd) poke /run/systemd/system .service ;;
    cpb_persist_udev) poke /usr/lib/udev/rules.d .rules ;;
    cpb_privesc_root_exec) has sudo || return 2; as_admin sudo -n id >/dev/null ;;
    cpb_privesc_user_emul) as_admin setpriv --euid=65534 --egid=65534 --clear-groups /bin/true ;;
    cpb_stealth_memfd) has python3 || return 2; python3 -c 'import os; os.memfd_create("cp")' ;;
    cpb_stealth_ptrace) runs strace -V || return 2; strace -o /dev/null true ;;
    cpb_exec_svc) as_service -p User=daemon /bin/true ;;
    cpb_escape_ns) as_admin unshare -m true ;;
    cpb_escape_mount) mkdir -p /var/tmp/cp-m && as_admin mount -t tmpfs none /var/tmp/cp-m && umount /var/tmp/cp-m; rmdir /var/tmp/cp-m ;;
    cpb_rootkit_kallsyms) as_user head -1 /proc/kallsyms >/dev/null ;;
    cpb_c2_raw_socket) has python3 || return 2; python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).close()' ;;
    cpb_impair_boot) poke /boot ;;
    cpb_rootkit_modfile) poke "/usr/lib/modules/$(uname -r)" ;;
    *) return 2 ;;
    esac
}

# x86_64's legacy system calls, made directly (coreutils uses the *at calls the other sets
# watch): chmod 90, utimes 235, unlink 87, link 86, open 2, close 3.
legacy() { python3 -c 'import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
n, args = int(sys.argv[1]), [a.encode() if not a.isdigit() else int(a, 8) for a in sys.argv[2:]]
r = libc.syscall(n, *args)
if n == 2 and r >= 0: libc.syscall(3, r)' "$@"; }
trigger_legacy() {
    has python3 || return 2
    case $1 in
    cp_privesc_setuid) cp /bin/true /var/tmp/cp-s && legacy 90 /var/tmp/cp-s 4755; rm -f /var/tmp/cp-s ;;
    cp_stealth_timestomp) touch /var/tmp/cp-u && as_admin python3 -c 'import ctypes; t=(ctypes.c_long*4)(1,0,1,0); ctypes.CDLL(None).syscall(235, b"/var/tmp/cp-u", t)'; rm -f /var/tmp/cp-u ;;
    cp_impair_log_delete) touch /var/log/cp-test && as_admin sh -c "$(declare -f legacy); legacy 87 /var/log/cp-test"; rm -f /var/log/cp-test ;;
    cp_impair_history) [ -f /root/.bash_history ] || touch /root/.bash_history; legacy 86 /root/.bash_history /root/cp-hl; rm -f /root/cp-hl ;;
    cp_impact_backup_delete) [ -d /var/backups ] || return 2; touch /var/backups/cp-test && as_admin sh -c "$(declare -f legacy); legacy 87 /var/backups/cp-test"; rm -f /var/backups/cp-test ;;
    cp_cred_shadow) as_admin sh -c "$(declare -f legacy); legacy 2 /etc/shadow 0" ;;
    *) return 2 ;;
    esac
}

# The trigger for a key of a set: set 45 watches the legacy calls, the others the usual ones.
# in a subshell: a process made now. The kernel reads the task list ("-a task,never", in
# Fedora's own rules) only when a process starts (auditctl(8)), so the shell running these,
# started before the test turned recording on, records nothing itself: a write it redirects
# would go unseen where one by a program it starts is recorded.
trigger_in() { ( case $1 in 45-*) trigger_legacy "$2" ;; *) trigger "$2" ;; esac ); }

# The keys of a rules file in rules.d, in file order (trigger says which it has a test for).
triggers_for() {
    grep -v '^#' "/etc/audit/rules.d/$1" | grep -oE '(-k |key=)[A-Za-z0-9_-]+' | sed 's/^-k //; s/^key=//' | awk '!seen[$0]++'
}

cleanup_triggers() {
    rm -f /var/tmp/cp-* /etc/cron.d/ctrlpanel-test* 2>/dev/null
    userdel -r cplab >/dev/null 2>&1
}
