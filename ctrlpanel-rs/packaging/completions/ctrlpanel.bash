# bash completion for ctrlpanel(1)                                 -*- shell-script -*-
#
# Install as "ctrlpanel" in a bash-completion directory, which loads it the first time ctrlpanel
# is completed: /usr/share/bash-completion/completions (packages), or
# /usr/local/share/bash-completion/completions (a local install), or
# ~/.local/share/bash-completion/completions (one user). Or source it from ~/.bashrc.
# `ctrlpanel completions bash` prints this file. Needs bash 4.2 or newer; bash-completion is
# optional.

# ctrlpanel's own listings, quietly: nothing when they fail (no root, no systemd).
_ctrlpanel_run() {
    command ctrlpanel "$@" 2>/dev/null
}

# Ids printed as "  id X" lines; stop at a section header (a line that starts with a letter)
# matching $1, if given.
_ctrlpanel_ids() {
    local stop=$1
    shift
    # awk: given a stop header, quit at the first line that starts with it; on an "id" line, strip
    # the "id " and anything after two spaces (the description), leaving the bare id.
    _ctrlpanel_run "$@" | awk -v stop="$stop" '
        stop != "" && index($0, stop) == 1 { exit }
        $1 == "id" { sub(/^[ \t]*id /, ""); sub(/  .*/, ""); print }'
}

# The function bash calls to complete ctrlpanel's arguments (complete -F, at the end). It reads
# the line up to the cursor rather than COMP_WORDS, collects every candidate for the word being
# typed in cand, and hands back those that start with it in COMPREPLY.
_ctrlpanel() {
    local line=${COMP_LINE:0:COMP_POINT} cur=""
    local -a words=() args=() cand=()
    # Split on blanks only: COMP_WORDS also splits at ":", which ids contain.
    read -r -a words <<< "$line"
    # The line doesn't end in a blank, so the cursor is in a word: that word is cur, the one to
    # complete, and it leaves the list. (A lone word is the command name itself.)
    if [[ $line != *[[:space:]] ]] && ((${#words[@]} > 1)); then
        cur=${words[${#words[@]}-1]}
        unset "words[${#words[@]}-1]"
    fi
    # Start after the word that runs ctrlpanel (it may follow sudo or a path).
    local w i start=1 ended=0
    for ((i = 0; i < ${#words[@]}; i++)); do
        if [[ ${words[i]##*/} == ctrlpanel ]]; then
            start=$((i + 1))
            break
        fi
    done
    # The words after it with options left out; after a lone "--" every word counts, even one that
    # starts with a dash. args[0] is the command and args[1] its subcommand.
    for ((i = start; i < ${#words[@]}; i++)); do
        w=${words[i]}
        if ((ended)) || [[ $w != -* ]]; then
            args+=("$w")
        elif [[ $w == -- ]]; then
            ended=1
        fi
    done
    # n: how many words are complete before the one being typed
    local cmd=${args[0]-} sub=${args[1]-} n=${#args[@]}

    # A word that starts with a dash: the options every command takes, plus those of this command
    # and subcommand.
    if [[ $cur == -* ]] && ((!ended)); then
        cand=(-n --dry-run -y --yes -h --help -V --version --)
        case $cmd in
            audit) cand+=(--json --fail-only) ;;
            fix) [[ -z $sub ]] && cand+=(--failed) ;;
            history) cand+=(--json) ;;
            cleanup) [[ -z $sub ]] && cand+=(--json) ;;
            settings) [[ -z $sub ]] && cand+=(--all --json); [[ $sub == show ]] && cand+=(--json) ;;
            tune) [[ -z $sub || $sub == suggest || $sub == check || $sub == profiles ]] && cand+=(--json) ;;
            mac | container) [[ -z $sub || ($cmd == mac && $n == 2 && $sub =~ ^(summary|port|fcontext|permissive|module|lsm)$) ]] && cand+=(--json) ;;
            disk) [[ -z $sub ]] && cand+=(--json); [[ $sub == mount ]] && cand+=(--boot) ;;
            pv | vg | lv) [[ -z $sub ]] && cand+=(--json) ;;
            sshkey) [[ $sub != add && $sub != remove && $sub != fix && $sub != new && $sub != import && $sub != export && $sub != passphrase && $sub != delete ]] && cand+=(--json) ;;
            preload) [[ -z $sub ]] && cand+=(--json) ;;
            temps) cand+=(--json) ;;
            smart) [[ -z $sub || ! $sub =~ ^(test|abort|on)$ ]] && cand+=(--json --wake) ;;
            troubleshoot) [[ $sub != history || ! ${args[2]-} =~ ^(on|off|every|keep)$ ]] && cand+=(--json) ;;
            investigate) [[ $sub =~ ^(timeline|commands|files|file|sweep|collect|list|verify)$ ]] && cand+=(--json); [[ $sub == commands && $n -eq 2 ]] && cand+=(--all) ;;
            controls) [[ $sub != install && ${args[2]-} =~ ^(|summary|rules|mine|files|samples|jails|check)$ ]] && cand+=(--json) ;;
            autostart) [[ -z $sub || $sub == status ]] && cand+=(--json) ;;
            scan) cand+=(--json) ;;
            modules) [[ -z $sub || $sub == idle ]] && cand+=(--all --json); [[ $sub == tree ]] && cand+=(--json); [[ $sub == add ]] && cand+=(--now --boot) ;;
            apps) [[ -z $sub || $sub == show || $sub == stats ]] && cand+=(--json) ;;
            net) [[ ! "$sub ${args[2]-}" =~ ^(alerts\ (add|remove)|monitor\ (on|off|keep|prometheus|textfile)|geoip\ (update|remove))$ ]] && [[ -z $sub || $sub == list || $sub == show || $sub == diagnose || $sub == speed || $sub == path || $sub == compare || $sub == lan || $sub == tcp || $sub == history || $sub == usage || $sub == alerts || $sub == monitor || $sub == sample || $sub == egress || $sub == capture || $sub == connections || $sub == geoip || $sub == whois ]] && cand+=(--json) ;;
            fstab) [[ -z $sub || $sub == list ]] && cand+=(--json); [[ $sub == add ]] && cand+=(--now) ;;
            fw) [[ -z $sub || $sub == list || $sub == bans || $sub == status || $sub == nat || $sub == rules ]] && cand+=(--json) ;;
            pkg) [[ $sub == search || $sub == repos || ($sub == recommended && $n -eq 2) ]] && cand+=(--json) ;;
            flatpak) [[ -z $sub || $sub == list || $sub == available ]] && cand+=(--json) ;;
            autofs) [[ -z $sub || $sub == list ]] && cand+=(--json) ;;
            raid) [[ -z $sub || $sub == list ]] && cand+=(--json) ;;
            btrfs) [[ -z $sub || $sub == list ]] && cand+=(--json) ;;
            backups) [[ -z $sub || $sub == list ]] && cand+=(--json) ;;
            logs) [[ $sub == forward && (n -eq 2 || ${args[2]-} == list) ]] && cand+=(--json) ;;
            shares) [[ -z $sub || $sub == list ]] && cand+=(--json) ;;
            ldap) [[ -z $sub || $sub == show ]] && cand+=(--json) ;;
            netdisk) [[ -z $sub || $sub == list ]] && cand+=(--json) ;;
            system) [[ -z $sub ]] && cand+=(--json) ;;
            proc) [[ $sub != signal && $sub != set ]] && cand+=(--json) ;;
            checks) cand+=(--markdown) ;;
            startup)
                case $sub in
                    "") cand+=(--all --json) ;;
                    boot | guests | entries) cand+=(--json) ;;
                    enable | disable) cand+=(--now) ;;
                esac
                ;;
        esac
    # the first word: a command
    elif ((n == 0)); then
        cand=(audit fix rollback history cleanup checks report profile settings tune service system proc sshkey ca mac swap lv vg pv disk container power startup apps net user group fstab pkg flatpak autofs raid btrfs backups logs shares ldap netdisk fw preload scan temps smart troubleshoot investigate controls autostart modules guide completions manpage)
    # A later word, by command and position: subcommands, or names read from the system or from
    # ctrlpanel's own listings.
    else
        case $cmd in
            # check ids: the first column of the check list
            fix)
                mapfile -t cand < <(_ctrlpanel_run checks | awk '{ print $1 }')
                ;;
            rollback)
                if ((n == 1)); then
                    # change ids: the history's second column where it looks like one (a UTC time,
                    # ...T...Z-, then a slug)
                    mapfile -t cand < <(_ctrlpanel_run history | awk '$2 ~ /T[0-9]+Z-/ { print $2 }')
                    cand+=(latest)
                fi
                ;;
            cleanup)
                if ((n == 1)); then
                    cand=(run)
                elif ((n == 2)) && [[ $sub == run ]]; then
                    cand=(pkg-cache orphans old-kernels journal tmp crash-dumps rotated-logs containers snap-revisions journal-size dpkg-configs flatpak-unused thumbnails dev-caches trash)
                fi
                ;;
            profile)
                if ((n == 1)); then
                    cand=(list show export load)
                elif ((n == 2)) && [[ $sub == show || $sub == load ]]; then
                    mapfile -t cand < <(compgen -f -X '!*.json' -- "${cur:-/etc/ctrlpanel/system-profiles/}")
                elif ((n >= 2)) && [[ $sub == export ]] && ((n >= 3)); then
                    cand=(tuning checks modules holds limits firewall)
                elif ((n == 3)) && [[ $sub == load ]]; then
                    cand=(firewall)
                fi
                ;;
            report)
                if ((n == 1)); then
                    cand=(full summary security firewall network users services packages storage hardware certificates modules tuning process)
                elif ((n == 2)) && [[ $sub == process ]]; then
                    mapfile -t cand < <(ls /proc | grep -E '^[0-9]+$')
                fi
                ;;
            sshkey)
                if ((n == 1)); then
                    cand=(add remove fix pairs new import export passphrase delete hostkeys)
                    mapfile -t -O "${#cand[@]}" cand < <(awk -F: '$3 >= 1000 && $3 < 60000 { print $1 }' /etc/passwd)
                elif ((n == 2)) && [[ $sub == add || $sub == remove || $sub == fix || $sub == pairs || $sub == new || $sub == import || $sub == export || $sub == passphrase || $sub == delete ]]; then
                    cand=(root)
                    mapfile -t -O "${#cand[@]}" cand < <(awk -F: '$3 >= 1000 && $3 < 60000 { print $1 }' /etc/passwd)
                elif ((n == 3)) && [[ $sub == new ]]; then
                    cand=(ed25519 rsa ecdsa ecdsa384)
                fi
                ;;
            ca)
                ((n == 1)) && cand=(trust untrust)
                ;;
            mac)
                if ((n == 1)); then
                    cand=(summary bool mode profile new-profile port fcontext permissive module lsm)
                elif ((n == 2)) && [[ $sub == mode ]]; then
                    cand=(enforcing permissive)
                elif ((n == 2)) && [[ $sub == port || $sub == permissive ]]; then
                    cand=(add remove)
                elif ((n == 2)) && [[ $sub == fcontext ]]; then
                    cand=(add set remove)
                elif ((n == 2)) && [[ $sub == module ]]; then
                    cand=(enable disable remove install)
                elif ((n == 2)) && [[ $sub == lsm ]]; then
                    cand=(set reset)
                elif ((n == 3)) && [[ $sub == bool ]]; then
                    cand=(on off)
                elif ((n == 3)) && [[ $sub == profile ]]; then
                    cand=(complain enforce disable enable remove edit local)
                fi
                ;;
            swap)
                ((n == 1)) && cand=(add)
                ;;
            lv)
                ((n == 1)) && cand=(add remove grow)
                ;;
            vg)
                ((n == 1)) && cand=(add extend remove)
                ;;
            pv)
                ((n == 1)) && cand=(add remove)
                ;;
            disk)
                if ((n == 1)); then
                    cand=(table part format delete mount umount remount)
                elif ((n == 3)); then
                    case $sub in
                        table) cand=(gpt dos) ;;
                        format) cand=(ext4 xfs btrfs vfat swap) ;;
                        part) cand=(all) ;;
                    esac
                elif ((n == 4)) && [[ $sub == part ]]; then
                    cand=(linux swap efi)
                fi
                ;;
            container)
                if ((n == 1)); then
                    cand=(start stop restart policy rm)
                elif ((n == 2)); then
                    mapfile -t cand < <(_ctrlpanel_run container | awk 'NF >= 3 { print $2 }')
                elif ((n == 3)) && [[ $sub == policy ]]; then
                    cand=(no always unless-stopped on-failure)
                fi
                ;;
            power)
                if ((n == 1)); then
                    cand=(reboot poweroff cancel)
                elif ((n == 2)) && [[ $sub == reboot || $sub == poweroff ]]; then
                    cand=(now +5 +15 +60)
                fi
                ;;
            service)
                if ((n == 1)); then
                    cand=(start stop restart limits)
                elif ((n == 2)); then
                    mapfile -t cand < <(systemctl list-units --type=service --no-legend --plain 2>/dev/null | awk '{ print $1 }')
                elif ((n >= 3)) && ((n % 2 == 1)) && [[ $sub == limits ]]; then
                    cand=(memory cpu tasks nice nofile)
                fi
                ;;
            system)
                if ((n == 1)); then
                    cand=(hostname timezone ntp locale keymap restart-services)
                elif ((n == 2)) && [[ $sub == timezone ]]; then
                    mapfile -t cand < <(timedatectl list-timezones 2>/dev/null)
                elif ((n == 2)) && [[ $sub == ntp ]]; then
                    cand=(on off)
                elif ((n == 2)) && [[ $sub == locale ]]; then
                    mapfile -t cand < <(localectl list-locales 2>/dev/null)
                elif ((n == 2)) && [[ $sub == keymap ]]; then
                    mapfile -t cand < <(localectl list-keymaps 2>/dev/null)
                fi
                ;;
            proc)
                if ((n == 1)); then
                    cand=(signal set)
                    mapfile -t -O "${#cand[@]}" cand < <(ls /proc | grep -E '^[0-9]+$')
                elif ((n == 2)) && [[ $sub == signal || $sub == set ]]; then
                    mapfile -t cand < <(ls /proc | grep -E '^[0-9]+$')
                elif ((n == 3)) && [[ $sub == signal ]]; then
                    cand=(TERM KILL HUP INT QUIT USR1 USR2 STOP CONT)
                elif ((n >= 3)) && ((n % 2 == 1)) && [[ $sub == set ]]; then
                    cand=(nice policy rt io io-level cpus oom nofile)
                fi
                ;;
            settings)
                if ((n == 1)); then
                    cand=(show set default)
                elif ((n == 2)); then
                    # setting names: the first column of `ctrlpanel settings`
                    mapfile -t cand < <(_ctrlpanel_run settings | awk '/^  / { print $1 }')
                fi
                ;;
            tune)
                if ((n == 1)); then
                    cand=(suggest check apply set profiles profile buffers)
                elif ((n == 2)) && [[ $sub == set ]]; then
                    # setting names: the second column of `ctrlpanel tune`
                    mapfile -t cand < <(_ctrlpanel_run tune | awk 'NF > 2 && $1 != "change" { print $2 }')
                elif ((n == 2)) && [[ $sub == profile ]]; then
                    mapfile -t cand < <(_ctrlpanel_run tune profiles | awk 'NF > 1 && $1 != "apply" { print $1 }')
                fi
                ;;
            completions)
                ((n == 1)) && cand=(bash zsh fish)
                ;;
            preload)
                ((n == 1)) && cand=(off)
                ;;
            scan)
                ((n == 1)) && cand=(deep)
                ;;
            apps)
                if ((n == 1)); then
                    cand=(show stats act setup check edit reload)
                elif ((n == 2)); then
                    # app ids: the first column of the app list
                    mapfile -t cand < <(_ctrlpanel_run apps | awk '{ print $1 }')
                elif ((n == 3)) && [[ $sub == edit ]]; then
                    # The file: lines of the app's details whose last field is an absolute path (a
                    # configuration file, or a link's target), the path being field 2. A unit line whose
                    # command ends in an absolute path gets through as well and offers its state word.
                    mapfile -t cand < <(_ctrlpanel_run apps show "${args[2]}" | awk '$NF ~ /^\// && $1 != "listening:" { print $2 }')
                elif ((n == 3)) && [[ $sub == act ]]; then
                    cand=(kill-query kill cancel terminate drain maint ready flush deliver hold release delete freeze thaw flush-cache reload sick auto unban kick close-share stop start purge)
                elif ((n == 3)) && [[ $sub == setup ]]; then
                    cand=(status-page control)
                fi
                ;;
            user)
                if ((n == 1)); then
                    cand=(add del groups shell lock unlock reset)
                elif ((n == 2)) && [[ $sub != add ]]; then
                    # accounts with regular-user ids, 1000 up to 60000 (login.defs' default UID_MIN and
                    # UID_MAX)
                    mapfile -t cand < <(awk -F: '$3 >= 1000 && $3 < 60000 { print $1 }' /etc/passwd)
                elif ((n >= 3)) && [[ $sub == add ]]; then
                    # the keywords that may follow a new account's name
                    cand=(shell groups name admin)
                elif ((n == 3)) && [[ $sub == shell ]]; then
                    # login shells: the paths in /etc/shells
                    mapfile -t cand < <(grep '^/' /etc/shells)
                elif ((n == 3)) && [[ $sub == groups ]]; then
                    # every group, or none for no supplementary groups at all
                    mapfile -t cand < <(cut -d: -f1 /etc/group)
                    cand+=(none)
                fi
                ;;
            group)
                if ((n == 1)); then
                    cand=(add del)
                elif ((n == 2)) && [[ $sub == del ]]; then
                    # groups in the same id range; system groups are left alone
                    mapfile -t cand < <(awk -F: '$3 >= 1000 && $3 < 60000 { print $1 }' /etc/group)
                fi
                ;;
            fstab)
                if ((n == 1)); then
                    cand=(list add remove edit mount umount)
                elif ((n == 2)) && [[ $sub == remove || $sub == mount || $sub == umount ]]; then
                    # fstab entries by mount point, or by device for swap, which has none; comment lines
                    # skipped
                    mapfile -t cand < <(awk '$1 !~ /^#/ && NF >= 3 { print ($3 == "swap" ? $1 : $2) }' /etc/fstab)
                elif ((n == 4)) && [[ $sub == add ]]; then
                    # the filesystem type, after the device and the mount point
                    cand=(ext4 xfs btrfs vfat nfs cifs tmpfs swap)
                fi
                ;;
            autofs)
                if ((n == 1)); then
                    cand=(list add-dir add add-direct remove start)
                elif ((n == 2)) && [[ $sub == add || $sub == remove ]]; then
                    # the mount points of the master map and its .autofs files
                    mapfile -t cand < <(cat /etc/auto.master /etc/auto.master.d/*.autofs 2>/dev/null | awk '$1 ~ /^\// { print $1 }')
                fi
                ;;
            btrfs)
                if ((n == 1)); then
                    cand=(list scrub scrub-cancel balance snapshot delete reset)
                elif ((n == 2)) && [[ $sub =~ ^(scrub|scrub-cancel|balance|snapshot|reset)$ ]]; then
                    # the btrfs mount points
                    mapfile -t cand < <(awk '$3 == "btrfs" { print $2 }' /proc/self/mounts 2>/dev/null)
                elif ((n == 3)) && [[ $sub == balance ]]; then
                    cand=(0 10 50 85)
                elif ((n == 2)) && [[ $sub == delete ]]; then
                    mapfile -t cand < <(compgen -d -- "$cur")
                fi
                ;;
            controls)
                if ((n == 1)); then
                    cand=(list install auditd fail2ban aide)
                elif ((n == 2)); then
                    case $sub in
                        install) cand=(auditd apparmor fail2ban aide) ;;
                        auditd) cand=(summary rules mine files samples get-samples add pick watch rule stig privileged syscalls-on remove) ;;
                        fail2ban) cand=(jails on off unban) ;;
                        aide) cand=(rules check update) ;;
                    esac
                elif ((n == 3)) && [[ $sub == auditd && ${args[2]-} == rule ]]; then
                    cand=(add remove)
                elif ((n == 3)) && [[ $sub == auditd && ${args[2]-} == add ]]; then
                    mapfile -t cand < <(for d in /usr/share/audit-rules /usr/share/audit/sample-rules /usr/share/doc/auditd/examples/rules; do [[ -d $d ]] && ls "$d"; done 2>/dev/null)
                fi
                ;;
            autostart)
                if ((n == 1)); then
                    cand=(status on off me allowed)
                elif ((n == 2)) && [[ $sub == me ]]; then
                    cand=(on off)
                elif ((n >= 2)) && [[ $sub == on ]]; then
                    if [[ $cur == @* ]]; then
                        mapfile -t cand < <(getent group | cut -d: -f1 | sed 's/^/@/')
                    else
                        mapfile -t cand < <(getent passwd | cut -d: -f1; echo all)
                    fi
                elif ((n == 2)) && [[ $sub == allowed ]]; then
                    mapfile -t cand < <(getent passwd | cut -d: -f1)
                fi
                ;;
            troubleshoot)
                if ((n == 1)); then
                    cand=(history)
                elif ((n == 2)) && [[ $sub == history ]]; then
                    cand=(days on off every keep today yesterday)
                elif ((n == 3)) && [[ ${args[2]-} == every ]]; then
                    cand=(1 2 5 10 15 20 30 60)
                fi
                ;;
            investigate)
                if ((n == 1)); then
                    cand=(timeline bodyfile commands files file sweep collect list verify)
                elif [[ $sub == collect ]]; then
                    case ${args[n - 1]} in
                        files | secrets) cand=(on off) ;;
                        case | by | why) cand=() ;;
                        *)
                            cand=(case by why files secrets)
                            ((n == 2)) && compopt -o dirnames 2>/dev/null
                            ;;
                    esac
                elif ((n == 2)) && [[ $sub == file || $sub == sweep || $sub == list || $sub == verify ]]; then
                    compopt -o default 2>/dev/null
                    cand=()
                elif [[ $sub == timeline ]] && ((n <= 4)); then
                    cand=(1h 6h 1d 3d 7d csv)
                fi
                ;;
            guide)
                if ((n == 1)); then
                    mapfile -t cand < <(_ctrlpanel_run guide | awk '/^[^ ]/ && !/^ctrlpanel/ { print tolower($1) }')
                fi
                ;;
            netdisk)
                if ((n == 1)); then
                    cand=(list nbd iscsi boot up down)
                elif ((n == 2)) && [[ $sub == nbd ]]; then
                    cand=(connect disconnect)
                elif ((n == 2)) && [[ $sub == iscsi ]]; then
                    cand=(discover login logout)
                elif ((n >= 3)) && [[ $sub == boot ]]; then
                    cand=(on off)
                elif ((n >= 5)) && [[ $sub == nbd ]]; then
                    cand=(port device noboot)
                elif ((n >= 5)) && [[ $sub == iscsi ]]; then
                    cand=(noboot)
                fi
                ;;
            ldap)
                if ((n == 1)); then
                    cand=(show join leave lookup flush)
                elif ((n >= 4)) && [[ $sub == join ]]; then
                    # after the server and the search base
                    cand=(tls starttls ldaps none ca name nohome nocache)
                fi
                ;;
            backups)
                if ((n == 1)); then
                    cand=(list run enable disable)
                elif ((n == 2)); then
                    # the jobs' names, as ctrlpanel lists them
                    mapfile -t cand < <(ctrlpanel backups --json 2>/dev/null | awk -F'"' '$2 == "name" { print $4 }')
                fi
                ;;
            logs)
                if ((n == 1)); then
                    cand=(forward)
                elif ((n == 2)) && [[ $sub == forward ]]; then
                    cand=(list add remove upload test)
                elif ((n == 3)) && [[ ${args[2]-} == remove ]]; then
                    # the forwards' destinations, and journal for the upload
                    mapfile -t cand < <(ctrlpanel logs forward --json 2>/dev/null | awk -F'"' '$2 == "target" { print $4 }'; echo journal)
                elif ((n == 4)) && [[ ${args[2]-} == add ]]; then
                    cand=(udp tcp tls)
                elif ((n == 5)) && [[ ${args[2]-} == add ]]; then
                    mapfile -t cand < <(compgen -f -- "${cur:-/etc/}")
                fi
                ;;
            shares)
                if ((n == 1)); then
                    cand=(list nfs smb mount unmount remount)
                elif ((n == 2)) && [[ $sub == nfs ]]; then
                    cand=(add remove)
                elif ((n == 2)) && [[ $sub == smb ]]; then
                    cand=(add remove password)
                elif ((n == 2)) && [[ $sub == mount ]]; then
                    cand=(nfs smb)
                elif ((n == 2)) && [[ $sub == unmount || $sub == remount ]]; then
                    # the network mounts
                    mapfile -t cand < <(awk '$3 ~ /^(nfs4?|cifs|smb3)$/ { print $2 }' /proc/mounts /etc/fstab 2>/dev/null | sort -u)
                elif ((n == 3)) && [[ $sub == smb && ${args[2]-} == password ]]; then
                    mapfile -t cand < <(compgen -u -- "$cur")
                elif ((n == 3)) && [[ ${args[2]-} == add || $sub == mount ]]; then
                    mapfile -t cand < <(compgen -d -- "${cur:-/srv/}")
                elif ((n == 4)) && [[ ${args[2]-} == add ]]; then
                    [[ $sub == smb ]] && mapfile -t cand < <(compgen -d -- "${cur:-/srv/}")
                elif ((n == 5)) && [[ ${args[2]-} == add ]]; then
                    cand=(rw ro)
                elif ((n == 4)) && [[ $sub == mount ]]; then
                    mapfile -t cand < <(compgen -d -- "${cur:-/mnt/}")
                fi
                ;;
            smart)
                if ((n == 1)); then
                    # the subcommands, or a drive: disks and NVMe controllers
                    cand=(test abort on)
                    mapfile -t -O ${#cand[@]} cand < <(ls /sys/block 2>/dev/null | sed -n 's/^\(nvme[0-9]*\)n[0-9]*$/\1/p; /^sd[a-z]*$/p' | sort -u)
                elif ((n == 2)) && [[ $sub =~ ^(test|abort|on)$ ]]; then
                    mapfile -t cand < <(ls /sys/block 2>/dev/null | sed -n 's/^\(nvme[0-9]*\)n[0-9]*$/\1/p; /^sd[a-z]*$/p' | sort -u)
                elif ((n == 3)) && [[ $sub == test ]]; then
                    cand=(short long)
                fi
                ;;
            raid)
                if ((n == 1)); then
                    cand=(list check repair idle remove add conf monitor schedule)
                elif ((n == 2)) && [[ $sub =~ ^(check|repair|idle|remove|add)$ ]]; then
                    # the arrays /proc/mdstat lists
                    mapfile -t cand < <(awk '$1 ~ /^md/ && $2 == ":" { print $1 }' /proc/mdstat 2>/dev/null)
                elif ((n == 3)) && [[ $sub == remove ]]; then
                    # that array's members
                    mapfile -t cand < <(ls /sys/block/"${args[2]}"/md 2>/dev/null | sed -n 's/^dev-//p')
                elif ((n == 3)) && [[ $sub == add ]]; then
                    mapfile -t cand < <(compgen -f -- "${cur:-/dev/}")
                fi
                ;;
            flatpak)
                if ((n == 1)); then
                    cand=(list available remote-add remote-delete install remove update unused)
                elif ((n == 2)) && [[ $sub == available || $sub == remote-delete || $sub == install ]]; then
                    # the configured remotes
                    mapfile -t cand < <(flatpak remotes --columns=name 2>/dev/null)
                elif ((n == 2)) && [[ $sub == remove ]]; then
                    mapfile -t cand < <(flatpak list --columns=application 2>/dev/null)
                elif ((n == 4)) && [[ $sub == remote-add ]]; then
                    cand=(unsigned)
                fi
                ;;
            pkg)
                if ((n == 1)); then
                    cand=(search install remove hold unhold repos repo recommended refresh upgrade repair)
                elif ((n == 2)) && [[ $sub == upgrade ]]; then
                    cand=(security full)
                elif ((n == 2)) && [[ $sub == recommended ]]; then
                    cand=(install)
                elif ((n == 2)) && [[ $sub == repo ]]; then
                    cand=(on off refresh)
                elif ((n == 3)) && [[ $sub == repo ]]; then
                    mapfile -t cand < <(_ctrlpanel_run pkg repos | awk 'NF >= 2 && $1 ~ /^(on|off|partly|n\/a|info)$/ { print $2 }')
                elif ((n == 4)) && [[ $sub == repo && ${args[2]} == on ]]; then
                    # the release series `pkg repos` lists under that entry
                    mapfile -t cand < <(_ctrlpanel_run pkg repos | awk -v id="${args[3]}" 'NF >= 2 && $1 ~ /^(on|off|partly|n\/a|info)$/ { cur = $2; next } cur == id && $1 == "series" { sub(/.*offered: /, ""); sub(/ \(.*/, ""); gsub(/[,)]/, ""); n = split($0, s, " "); for (j = 1; j <= n; j++) print s[j] }')
                fi
                ;;
            fw)
                if ((n == 1)); then
                    cand=(status setup list rules add edit delete preset nat forward masquerade ipforward bans unban)
                elif ((n == 2)) && [[ $sub == forward || $sub == masquerade ]]; then
                    cand=(add remove)
                elif ((n == 2)) && [[ $sub == ipforward ]]; then
                    cand=(on off)
                elif ((n == 3)) && [[ $sub == forward ]]; then
                    cand=(tcp udp)
                elif ((n == 3)) && [[ $sub == masquerade ]]; then
                    cand=(/sys/class/net/*)
                    cand=("${cand[@]##*/}")
                elif ((n == 2)) && [[ $sub == preset ]]; then
                    cand=(listening ssh web mail dns ntp dhcp files postgres mysql redis mongodb desktop)
                elif ((n >= 3)) && [[ $sub == preset ]]; then
                    cand=(from only)
                elif ((n == 2)) && [[ $sub == add ]]; then
                    # the action of a new rule; after the port, a protocol or the from keyword
                    cand=(allow deny reject limit)
                elif ((n >= 4)) && [[ $sub == add ]]; then
                    cand=(tcp udp any from)
                fi
                ;;
            net)
                if ((n == 1)); then
                    cand=(list show set add edit remove up down bridge bond diagnose speed path compare lan tcp history usage alerts monitor sample egress metrics capture connections geoip whois)
                elif ((n == 2)) && [[ $sub == monitor ]]; then
                    cand=(status on off keep prometheus textfile)
                elif ((n == 3)) && [[ $sub == monitor && ${args[2]-} == prometheus ]]; then
                    cand=(on off)
                elif ((n == 3)) && [[ $sub == monitor && ${args[2]-} == textfile ]]; then
                    cand=(off)
                    compopt -o dirnames 2>/dev/null
                elif ((n >= 4)) && [[ $sub == monitor && ${args[2]-} == prometheus ]]; then
                    cand=(listen allow)
                elif ((n == 2)) && [[ $sub == metrics ]]; then
                    cand=(--http)
                elif ((n >= 2)) && [[ $sub == capture ]]; then
                    if [[ ${args[n-1]-} == write || ${args[n-1]-} == read ]]; then
                        compopt -o default 2>/dev/null
                        cand=()
                    elif [[ " ${args[*]:2} " == *" filter "* ]]; then
                        [[ ${args[n-1]} =~ ^(host|net|port|portrange)$ ]] || cand=(host net port portrange src dst and or not tcp udp icmp icmp6 arp ip ip6 dns mdns llmnr tls http ssh dhcp ntp quic mysql postgresql redis mqtt ftp wireguard openvpn snmp stun bittorrent ssdp netbios)
                    elif [[ ${args[n-1]} =~ ^(seconds|count|snap|size)$ ]]; then
                        cand=()
                    elif [[ ${args[2]-} == read ]]; then
                        cand=(count quiet whole filter)
                    elif ((n > 2)); then
                        cand=(seconds count snap size write promisc quiet whole filter)
                    else
                        # an interface, any or read come first, if at all
                        cand=(/sys/class/net/*)
                        cand=("${cand[@]##*/}" any read seconds count snap size write promisc quiet whole filter)
                    fi
                elif ((n >= 2)) && [[ $sub == connections ]]; then
                    if [[ " ${args[*]:2} " == *" filter "* ]]; then
                        # the words that pick connections: a value goes right after the colon
                        compopt -o nospace 2>/dev/null
                        cand=(process: pid: unit: user: container: port: sport: dport: host: src: dst: state: proto: app: name: sni: domain: iface: vlan: where: is:out is:in is:local is:ipv6 state:new state:open state:idle state:ending state:closed state:failed proto:tcp proto:udp app:dns app:mdns app:llmnr app:tls app:http app:ssh app:dhcp app:ntp app:quic app:mysql app:postgresql app:redis app:mqtt app:ftp app:wireguard app:openvpn app:snmp app:stun app:bittorrent app:ssdp app:netbios not)
                    elif [[ ${args[2]-} == watch ]]; then
                        # the number after seconds is free; packets takes an interface, or none for all
                        [[ ${args[n-1]} == seconds ]] || cand=(all seconds packets hook filter)
                        if [[ ${args[n-1]} == packets ]]; then
                            cand=(/sys/class/net/*)
                            cand=("${cand[@]##*/}" any all seconds hook filter)
                        fi
                    else
                        cand=(all filter)
                        ((n == 2)) && cand+=(watch)
                    fi
                elif ((n == 2)) && [[ $sub == geoip ]]; then
                    cand=(update remove)
                elif ((n == 2)) && [[ $sub == alerts ]]; then
                    cand=(log add remove)
                elif ((n == 3)) && [[ $sub == alerts && ${args[2]-} == add ]]; then
                    cand=(rate errors drops down flap gateway dns internet egress)
                elif ((n >= 2)) && [[ $sub == usage ]]; then
                    cand=(/sys/class/net/*)
                    cand=("${cand[@]##*/}" range 1h 6h 24h 7d 30d)
                elif ((n >= 2)) && [[ $sub == diagnose || $sub == speed || $sub == path || $sub == lan || $sub == compare ]]; then
                    # an interface, then the keywords each takes (the value after a keyword is free)
                    cand=(/sys/class/net/*)
                    cand=("${cand[@]##*/}" target)
                    [[ $sub == speed ]] && cand+=(server size small normal large streams)
                    [[ $sub == lan ]] && cand+=(serve port seconds streams reverse)
                elif ((n == 2)) && [[ $sub == bridge || $sub == bond ]]; then
                    # the new device's name: free-form
                    cand=()
                elif ((n >= 3)) && [[ $sub == bridge || $sub == bond ]]; then
                    # members (interface names), then the bond's mode and the addressing
                    cand=(/sys/class/net/*)
                    cand=("${cand[@]##*/}" mode active-backup balance-rr balance-xor broadcast 802.3ad balance-tlb balance-alb dhcp static none gw dns)
                elif ((n == 2)) && [[ $sub != list ]]; then
                    # interface names: the entries of /sys/class/net without the path
                    cand=(/sys/class/net/*)
                    cand=("${cand[@]##*/}")
                elif ((n == 3)) && [[ $sub == set || $sub == add ]]; then
                    cand=(dhcp static)
                elif ((n >= 4)) && [[ $sub == set || $sub == add ]]; then
                    # after the method and address: the keywords for gateway, DNS servers, MTU,
                    # IPv6 and static routes
                    cand=(gw dns mtu ipv6 addr6 gw6 routes)
                fi
                ;;
            modules)
                if ((n == 1)); then
                    cand=(idle block unblock load unload tree add)
                elif ((n == 2)) && [[ $sub == block ]]; then
                    # modules from the full list whose state column says loaded, can (load) or blacklisted
                    mapfile -t cand < <(_ctrlpanel_run modules --all | awk 'NF >= 3 && $2 ~ /^(loaded|can|blacklisted)$/ { print $1 }')
                elif ((n == 2)) && [[ $sub == unblock ]]; then
                    # what ctrlpanel's own modprobe.d file blacklists: the only blocks it lifts
                    mapfile -t cand < <(awk '$1 == "blacklist" { print $2 }' /etc/modprobe.d/60-ctrlpanel-hardening.conf 2>/dev/null)
                fi
                ;;
            startup)
                if ((n == 1)); then
                    cand=(boot enable disable mask unmask on off target timeout param entries default guests guest order)
                elif ((n == 2)); then
                    case $sub in
                        enable | disable | mask | unmask)
                            # every unit file: systemctl's first column, with no legend, pager or bullets
                            mapfile -t cand < <(systemctl list-unit-files --no-legend --no-pager --plain 2>/dev/null | awk '{ print $1 }')
                            ;;
                        # startup entries: the ids ctrlpanel's startup report lists, up to its VMs and
                        # containers part
                        on | off) mapfile -t cand < <(_ctrlpanel_ids "VMs and containers" startup) ;;
                        target) cand=(graphical multi-user) ;;
                        param) cand=(add remove) ;;
                        default)
                            # boot menu entries by id (a number from the list works too)
                            mapfile -t cand < <(_ctrlpanel_ids "" startup entries)
                            ;;
                        guest) cand=(on off) ;;
                        # guests by id
                        order) mapfile -t cand < <(_ctrlpanel_ids "" startup guests) ;;
                    esac
                elif ((n == 3)) && [[ $sub == guest ]]; then
                    mapfile -t cand < <(_ctrlpanel_ids "" startup guests)
                fi
                ;;
        esac
    fi

    # Keep the candidates that start with cur, each quoted for the shell (printf %q) so a name with
    # spaces or special characters goes in safely.
    COMPREPLY=()
    local c q
    for c in "${cand[@]}"; do
        [[ -n $c && $c == "$cur"* ]] || continue
        printf -v q '%q' "$c"
        COMPREPLY+=("$q")
    done
    # bash replaces only the text after the last ":" (it is in COMP_WORDBREAKS), so offer the rest.
    if [[ $cur == *:* && $COMP_WORDBREAKS == *:* ]]; then
        local done_part=${cur%"${cur##*:}"}
        for i in "${!COMPREPLY[@]}"; do
            COMPREPLY[i]=${COMPREPLY[i]#"$done_part"}
        done
    fi
}

# complete ctrlpanel's arguments with _ctrlpanel
complete -F _ctrlpanel ctrlpanel
