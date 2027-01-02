# fish completion for ctrlpanel(1)
#
# Install as "ctrlpanel.fish" in a completions directory: /usr/share/fish/vendor_completions.d
# (packages), /etc/fish/completions (a local install for every user) or
# ~/.config/fish/completions (one user). `ctrlpanel completions fish` prints this file.
#
# Compared with the bash and zsh scripts, this one doesn't offer the keywords after a new
# account's name, group names, the filesystem type of a new fstab line, the protocol of a new
# firewall rule, an interface's gateway, DNS and MTU keywords, or an app's files.

# The words typed before the cursor: -x on fish 4, -o (deprecated there) on fish 3.
function __ctrlpanel_tokens
    commandline -xpc 2>/dev/null; or commandline -opc
end

# Positional words after "ctrlpanel", without options ("--" ends the options).
function __ctrlpanel_args
    set -l ended 0
    set -l started 0
    # Skip up to the word that runs ctrlpanel (its last path part is ctrlpanel: it may follow sudo
    # or be a path), then print each word that isn't an option; after a lone "--", every word.
    for t in (__ctrlpanel_tokens)
        if test $started -eq 0
            test (string replace -r '.*/' '' -- $t) = ctrlpanel; and set started 1
            continue
        end
        if test $ended -eq 1; or not string match -q -- '-*' $t
            echo $t
        else if test "$t" = --
            set ended 1
        end
    end
end

# True when completing positional word N (0 is the command), after the given words.
function __ctrlpanel_at --argument-names n
    set -l args (__ctrlpanel_args)
    # exactly N complete words before the cursor, then each given word in its place (args[1] is the
    # command)
    test (count $args) -eq $n; or return 1
    set -e argv[1]
    for i in (seq (count $argv))
        test "$args[$i]" = "$argv[$i]"; or return 1
    end
end

# True when the command (and subcommand, if given) is the one typed.
function __ctrlpanel_cmd
    # unlike __ctrlpanel_at, any number of words may follow the given ones
    set -l args (__ctrlpanel_args)
    for i in (seq (count $argv))
        test "$args[$i]" = "$argv[$i]"; or return 1
    end
end

# ctrlpanel's own listings, quietly: nothing when they fail (no root, no systemd).
function __ctrlpanel_ids --argument-names stop
    # argv[1] was the stop header (stop); the rest is the ctrlpanel command to run
    set -e argv[1]
    # awk: given a stop header, quit at the first line that starts with it; on an "id" line, strip
    # the "id " and anything after two spaces (the description), leaving the bare id.
    command ctrlpanel $argv 2>/dev/null | awk -v stop="$stop" '
        stop != "" && index($0, stop) == 1 { exit }
        $1 == "id" { sub(/^[ \t]*id /, ""); sub(/  .*/, ""); print }'
end

# check ids, each with its title after a tab: fish shows what follows a tab as the description
function __ctrlpanel_checks
    command ctrlpanel checks 2>/dev/null | awk '{ id = $1; $1 = ""; $2 = ""; sub(/^ +/, ""); print id "\t" $0 }'
end

# latest, then the change ids from the history (its second column, where it looks like one: a
# UTC time, ...T...Z-, then a slug)
function __ctrlpanel_changes
    echo latest
    command ctrlpanel history 2>/dev/null | awk '$2 ~ /T[0-9]+Z-/ { print $2 }'
end

# every unit file: systemctl's first column, with no legend, pager or bullets
function __ctrlpanel_units
    systemctl list-unit-files --no-legend --no-pager --plain 2>/dev/null | awk '{ print $1 }'
end

# -f: no file names, as every argument is a word or an id
complete -c ctrlpanel -f

# Options
# -n: the condition under which a rule applies; -s and -l: the short and long spelling; -d: the
# description shown beside it
complete -c ctrlpanel -s n -l dry-run -d 'Show previews but change nothing'
complete -c ctrlpanel -s y -l yes -d "Don't ask before applying"
complete -c ctrlpanel -s h -l help -d 'Show the help'
complete -c ctrlpanel -s V -l version -d 'Show the version'
complete -c ctrlpanel -n '__ctrlpanel_cmd audit' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_cmd audit' -l fail-only -d 'Only failing checks'
complete -c ctrlpanel -n '__ctrlpanel_at 1 fix' -l failed -d 'Every failing check that is safe in bulk'
complete -c ctrlpanel -n '__ctrlpanel_cmd history; or __ctrlpanel_at 1 cleanup' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_cmd checks' -l markdown -d 'Markdown table'
complete -c ctrlpanel -n '__ctrlpanel_at 1 tune; or __ctrlpanel_cmd tune suggest; or __ctrlpanel_cmd tune check; or __ctrlpanel_cmd tune profiles' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 1 preload; or __ctrlpanel_at 1 modules; or __ctrlpanel_at 1 apps; or __ctrlpanel_cmd apps show; or __ctrlpanel_at 1 net; or __ctrlpanel_cmd net list; or __ctrlpanel_cmd net show' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 1 modules' -l all -d 'Every module, not only those from outside the kernel package'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -l all -d 'Every unit file, not only those that start at boot'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup; or __ctrlpanel_cmd startup boot; or __ctrlpanel_cmd startup guests; or __ctrlpanel_cmd startup entries' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_cmd startup enable; or __ctrlpanel_cmd startup disable' -l now -d 'Also start or stop it now'

# Commands
# -a: the candidates, a list of words or (a command) run at completion time. "__ctrlpanel_at 0":
# nothing typed after ctrlpanel yet.
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a audit -d 'Run the hardening audit'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a fix -d 'Preview and apply fixes for checks'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a rollback -d 'Undo a recorded change'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a history -d 'List recorded changes'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a cleanup -d 'What each clean-up task would free'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a checks -d 'List every hardening check'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a report -d 'A Markdown report of the machine or one section'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a profile -d 'System profiles: list, show, export, load'
complete -c ctrlpanel -n '__ctrlpanel_at 1 profile' -a 'list show export load'
complete -c ctrlpanel -n '__ctrlpanel_cmd profile export' -a 'tuning checks modules holds limits firewall'
complete -c ctrlpanel -n '__ctrlpanel_at 3 profile load' -a firewall
complete -c ctrlpanel -n '__ctrlpanel_at 1 report' -a 'full summary security firewall network users services packages storage hardware certificates modules tuning process'
complete -c ctrlpanel -n '__ctrlpanel_at 2 report process' -a '(__fish_complete_pids)' -d 'process ID'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a settings -d 'SSH, passwords, journal, power, DNS, updates'
complete -c ctrlpanel -n '__ctrlpanel_at 1 settings' -a 'show set default'
complete -c ctrlpanel -n '__ctrlpanel_at 1 settings; or __ctrlpanel_cmd settings show' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 1 settings' -l all -d 'Also what this system does not have'
complete -c ctrlpanel -n '__ctrlpanel_at 2 settings' -a '(ctrlpanel settings 2>/dev/null | awk \'/^  / { print $1 }\')'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a tune -d 'Kernel settings, suggestions and profiles'
complete -c ctrlpanel -n '__ctrlpanel_at 1 tune' -a 'suggest check apply set profiles profile buffers'
complete -c ctrlpanel -n '__ctrlpanel_at 2 tune profile' -a '(ctrlpanel tune profiles 2>/dev/null | awk \'NF > 1 && $1 != "apply" { print $1 }\')'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a startup -d 'What starts at boot, at login and on a schedule'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a apps -d 'Installed server software and its configuration'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a net -d 'Network interfaces and the tool that configures each one'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a user -d 'Add, delete or change an account'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a group -d 'Add or delete a group'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a fstab -d '/etc/fstab entries'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a pkg -d 'Search, install or remove a package'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a flatpak -d 'Flatpak remotes, apps and runtimes'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a autofs -d 'autofs mount points, maps and shares'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a raid -d 'software RAID arrays, their members, checks and monitoring'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a btrfs -d 'btrfs space, device errors, scrub, balance and snapshots'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a backups -d 'backup jobs: last success, schedule, where to'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a logs -d 'logs sent off this machine'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a shares -d 'NFS exports and Samba shares, shares mounted here'
complete -c ctrlpanel -n '__ctrlpanel_at 1 shares' -a 'list nfs smb mount unmount remount'
complete -c ctrlpanel -n '__ctrlpanel_at 1 shares; or __ctrlpanel_at 2 shares list' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 2 shares nfs' -a 'add remove'
complete -c ctrlpanel -n '__ctrlpanel_at 2 shares smb' -a 'add remove password'
complete -c ctrlpanel -n '__ctrlpanel_at 2 shares mount' -a 'nfs smb'
complete -c ctrlpanel -n '__ctrlpanel_at 3 shares smb password' -a '(__fish_complete_users)'
complete -c ctrlpanel -n '__ctrlpanel_at 5 shares nfs add; or __ctrlpanel_at 5 shares smb add' -a 'rw ro'
complete -c ctrlpanel -n '__ctrlpanel_at 2 shares unmount' -a '(string match -r "^\\S+ \\S+ (nfs4?|cifs|smb3) " < /proc/mounts | string split -f2 " ")'
complete -c ctrlpanel -n '__ctrlpanel_at 2 shares remount' -a '(string match -r "^\\S+ \\S+ (nfs4?|cifs|smb3) " < /proc/mounts | string split -f2 " ")'
complete -c ctrlpanel -n '__ctrlpanel_at 1 logs' -a forward -d 'what sends logs off this machine'
complete -c ctrlpanel -n '__ctrlpanel_at 2 logs forward' -a 'list add remove upload test'
complete -c ctrlpanel -n '__ctrlpanel_at 2 logs forward; or __ctrlpanel_at 3 logs forward list' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 3 logs forward remove' -a '(ctrlpanel logs forward --json 2>/dev/null | string match -rg \'"target": "([^"]*)"\'; echo journal)'
complete -c ctrlpanel -n '__ctrlpanel_at 4 logs forward add' -a 'udp tcp tls'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a ldap -d 'Where accounts come from; join or leave an LDAP directory'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a netdisk -d 'Network block devices: NBD and iSCSI'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a fw -d 'Firewall rules'
complete -c ctrlpanel -n '__ctrlpanel_at 1 user' -a 'add del groups shell lock unlock reset'
# accounts with regular-user ids, 1000 up to 60000 (login.defs' default UID_MIN and UID_MAX);
# inside single quotes, \' is a quote
complete -c ctrlpanel -n '__ctrlpanel_at 2 user del; or __ctrlpanel_at 2 user groups; or __ctrlpanel_at 2 user shell' -a '(awk -F: \'$3 >= 1000 && $3 < 60000 { print $1 }\' /etc/passwd)'
complete -c ctrlpanel -n '__ctrlpanel_at 3 user shell' -a '(grep "^/" /etc/shells)'
complete -c ctrlpanel -n '__ctrlpanel_at 1 group' -a 'add del'
complete -c ctrlpanel -n '__ctrlpanel_at 1 fstab' -a 'list add remove edit mount umount'
# fstab entries by mount point, or by device for swap, which has none; comment lines skipped
complete -c ctrlpanel -n '__ctrlpanel_at 2 fstab remove; or __ctrlpanel_at 2 fstab mount; or __ctrlpanel_at 2 fstab umount' -a '(awk \'$1 !~ /^#/ && NF >= 3 { print ($3 == "swap" ? $1 : $2) }\' /etc/fstab)'
complete -c ctrlpanel -n '__ctrlpanel_cmd fstab add' -l now -d 'Mount it too'
complete -c ctrlpanel -n '__ctrlpanel_at 1 pkg' -a 'search install remove hold unhold repos repo recommended refresh upgrade repair'
complete -c ctrlpanel -n '__ctrlpanel_at 2 pkg repo' -a 'on off refresh'
complete -c ctrlpanel -n '__ctrlpanel_at 3 pkg repo' -a '(command ctrlpanel pkg repos 2>/dev/null | awk \'NF >= 2 && $1 ~ /^(on|off|partly|n\\/a|info)$/ { print $2 }\')'
complete -c ctrlpanel -n '__ctrlpanel_at 4 pkg repo on' -a '(command ctrlpanel pkg repos 2>/dev/null | awk -v id=(commandline -opc)[-1] \'NF >= 2 && $1 ~ /^(on|off|partly|n\\/a|info)$/ { cur = $2; next } cur == id && $1 == "series" { sub(/.*offered: /, ""); sub(/ \\(.*/, ""); gsub(/[,)]/, ""); n = split($0, s, " "); for (j = 1; j <= n; j++) print s[j] }\')' -d 'release series'
complete -c ctrlpanel -n '__ctrlpanel_at 2 pkg upgrade' -a 'security full'
complete -c ctrlpanel -n '__ctrlpanel_at 2 pkg recommended' -a install
complete -c ctrlpanel -n '__ctrlpanel_at 1 flatpak' -a 'list available remote-add remote-delete install remove update unused'
complete -c ctrlpanel -n '__ctrlpanel_at 1 autofs' -a 'list add-dir add add-direct remove start'
complete -c ctrlpanel -n '__ctrlpanel_at 1 autofs; or __ctrlpanel_at 2 autofs list' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 2 autofs add; or __ctrlpanel_at 2 autofs remove' -a '(cat /etc/auto.master /etc/auto.master.d/*.autofs 2>/dev/null | awk \'$1 ~ /^\\// { print $1 }\')'
complete -c ctrlpanel -n '__ctrlpanel_at 1 btrfs' -a 'list scrub scrub-cancel balance snapshot delete reset'
complete -c ctrlpanel -n '__ctrlpanel_at 1 backups' -a 'list run enable disable'
complete -c ctrlpanel -n '__ctrlpanel_at 1 ldap' -a 'show join leave lookup flush'
complete -c ctrlpanel -n '__ctrlpanel_at 1 netdisk' -a 'list nbd iscsi boot up down'
complete -c ctrlpanel -n '__ctrlpanel_at 1 netdisk; or __ctrlpanel_at 2 netdisk list' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 2 netdisk nbd' -a 'connect disconnect'
complete -c ctrlpanel -n '__ctrlpanel_at 2 netdisk iscsi' -a 'discover login logout'
complete -c ctrlpanel -n '__ctrlpanel_at 3 netdisk boot' -a 'on off'
complete -c ctrlpanel -n '__ctrlpanel_at 5 netdisk nbd' -a 'port device noboot'
complete -c ctrlpanel -n '__ctrlpanel_at 5 netdisk iscsi' -a 'noboot'
complete -c ctrlpanel -n '__ctrlpanel_at 1 ldap; or __ctrlpanel_at 2 ldap show' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 4 ldap join' -a 'tls starttls ldaps none ca name nohome nocache'
complete -c ctrlpanel -n '__ctrlpanel_at 1 backups; or __ctrlpanel_at 2 backups list' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 1 btrfs; or __ctrlpanel_at 2 btrfs list' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 2 btrfs scrub; or __ctrlpanel_at 2 btrfs scrub-cancel; or __ctrlpanel_at 2 btrfs balance; or __ctrlpanel_at 2 btrfs snapshot; or __ctrlpanel_at 2 btrfs reset' -a '(awk \'$3 == "btrfs" { print $2 }\' /proc/self/mounts 2>/dev/null)' -d 'btrfs mount point'
complete -c ctrlpanel -n '__ctrlpanel_at 1 raid' -a 'list check repair idle remove add conf monitor schedule'
complete -c ctrlpanel -n '__ctrlpanel_at 1 raid; or __ctrlpanel_at 2 raid list' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 2 raid check; or __ctrlpanel_at 2 raid repair; or __ctrlpanel_at 2 raid idle; or __ctrlpanel_at 2 raid remove; or __ctrlpanel_at 2 raid add' -a '(awk \'$1 ~ /^md/ && $2 == ":" { print $1 }\' /proc/mdstat 2>/dev/null)' -d 'array'
complete -c ctrlpanel -n '__ctrlpanel_at 1 flatpak; or __ctrlpanel_cmd flatpak list; or __ctrlpanel_cmd flatpak available' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 2 flatpak available; or __ctrlpanel_at 2 flatpak remote-delete; or __ctrlpanel_at 2 flatpak install' -a '(flatpak remotes --columns=name 2>/dev/null)'
complete -c ctrlpanel -n '__ctrlpanel_at 2 flatpak remove' -a '(flatpak list --columns=application 2>/dev/null)'
complete -c ctrlpanel -n '__ctrlpanel_at 1 fw' -a 'status setup list rules add edit delete preset nat forward masquerade ipforward bans unban'
complete -c ctrlpanel -n '__ctrlpanel_at 2 fw forward; or __ctrlpanel_at 2 fw masquerade' -a 'add remove'
complete -c ctrlpanel -n '__ctrlpanel_at 2 fw ipforward' -a 'on off'
complete -c ctrlpanel -n '__ctrlpanel_at 3 fw forward add; or __ctrlpanel_at 3 fw forward remove' -a 'tcp udp' -d 'protocol'
complete -c ctrlpanel -n '__ctrlpanel_at 2 fw preset' -a 'listening ssh web mail dns ntp dhcp files postgres mysql redis mongodb desktop'
complete -c ctrlpanel -n '__ctrlpanel_cmd fw bans; or __ctrlpanel_cmd fw status; or __ctrlpanel_cmd fw rules; or __ctrlpanel_cmd fw nat' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a service -d 'Start, stop or restart a unit; resource limits'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a system -d 'Host name, time zone, NTP, locale, keymap, restarts'
complete -c ctrlpanel -n '__ctrlpanel_at 1 system' -a 'hostname timezone ntp locale keymap restart-services'
complete -c ctrlpanel -n '__ctrlpanel_at 1 system' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 2 system ntp' -a 'on off'
complete -c ctrlpanel -n '__ctrlpanel_at 2 system timezone' -a '(timedatectl list-timezones 2>/dev/null)'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a proc -d 'A process: settings, a signal, new settings'
complete -c ctrlpanel -n '__ctrlpanel_at 1 proc' -a 'signal set (__fish_complete_pids)'
complete -c ctrlpanel -n '__ctrlpanel_at 2 proc signal; or __ctrlpanel_at 2 proc set' -a '(__fish_complete_pids)'
complete -c ctrlpanel -n '__ctrlpanel_at 3 proc signal' -a 'TERM KILL HUP INT QUIT USR1 USR2 STOP CONT'
complete -c ctrlpanel -n '__ctrlpanel_cmd proc set' -a 'nice policy rt io io-level cpus oom nofile'
complete -c ctrlpanel -n '__ctrlpanel_cmd proc; and not __ctrlpanel_cmd proc signal; and not __ctrlpanel_cmd proc set' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a sshkey -d 'SSH keys: authorized keys and key pairs'
complete -c ctrlpanel -n '__ctrlpanel_at 1 sshkey' -a 'add remove fix'
complete -c ctrlpanel -n '__ctrlpanel_at 1 sshkey' -a pairs -d 'Key pairs in each ~/.ssh, and host keys'
complete -c ctrlpanel -n '__ctrlpanel_at 1 sshkey' -a new -d 'Make a key pair (ssh-keygen asks for the passphrase)'
complete -c ctrlpanel -n '__ctrlpanel_at 1 sshkey' -a import -d 'Import a private key from stdin'
complete -c ctrlpanel -n '__ctrlpanel_at 1 sshkey' -a export -d 'Print the public key, or copy the private key to a file'
complete -c ctrlpanel -n '__ctrlpanel_at 1 sshkey' -a passphrase -d 'Set or change a key passphrase'
complete -c ctrlpanel -n '__ctrlpanel_at 1 sshkey' -a delete -d 'Delete a key pair for good'
complete -c ctrlpanel -n '__ctrlpanel_at 1 sshkey' -a hostkeys -d 'Host keys: fingerprints, known_hosts and SSHFP'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a ca -d 'Trust or untrust a CA certificate'
complete -c ctrlpanel -n '__ctrlpanel_at 1 ca' -a 'trust untrust'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a mac -d 'SELinux, AppArmor and LSMs'
complete -c ctrlpanel -n '__ctrlpanel_at 1 mac' -a 'summary bool mode profile new-profile port fcontext permissive module lsm'
complete -c ctrlpanel -n '__ctrlpanel_at 2 mac mode' -a 'enforcing permissive'
complete -c ctrlpanel -n '__ctrlpanel_cmd mac profile' -a 'complain enforce disable enable remove edit local'
complete -c ctrlpanel -n '__ctrlpanel_at 2 mac port; or __ctrlpanel_at 2 mac permissive' -a 'add remove'
complete -c ctrlpanel -n '__ctrlpanel_at 2 mac fcontext' -a 'add set remove'
complete -c ctrlpanel -n '__ctrlpanel_at 2 mac module' -a 'enable disable remove install'
complete -c ctrlpanel -n '__ctrlpanel_at 2 mac lsm' -a 'set reset'
complete -c ctrlpanel -n '__ctrlpanel_cmd mac bool' -a 'on off'
for page in summary port fcontext permissive module lsm
    complete -c ctrlpanel -n "__ctrlpanel_at 2 mac $page" -l json -d 'JSON output'
end
complete -c ctrlpanel -n '__ctrlpanel_at 1 mac; or __ctrlpanel_at 1 container; or __fish_seen_subcommand_from sshkey; and not __fish_seen_subcommand_from add remove fix new import export passphrase delete' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a swap -d 'Add a swap file'
complete -c ctrlpanel -n '__ctrlpanel_at 1 swap' -a add
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a lv -d 'Logical volumes: list, add, remove, grow'
complete -c ctrlpanel -n '__ctrlpanel_at 1 lv' -a 'add remove grow'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a vg -d 'Volume groups: list, add, extend, remove'
complete -c ctrlpanel -n '__ctrlpanel_at 1 vg' -a 'add extend remove'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a pv -d 'Physical volumes: list, add, remove'
complete -c ctrlpanel -n '__ctrlpanel_at 1 pv' -a 'add remove'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a disk -d 'Disks: tables, partitions, file systems, mounts'
complete -c ctrlpanel -n '__ctrlpanel_at 1 disk' -a 'table part format delete mount umount remount'
complete -c ctrlpanel -n '__ctrlpanel_at 3 disk table' -a 'gpt dos'
complete -c ctrlpanel -n '__ctrlpanel_at 3 disk format' -a 'ext4 xfs btrfs vfat swap'
complete -c ctrlpanel -n '__ctrlpanel_at 4 disk part' -a 'linux swap efi'
complete -c ctrlpanel -n '__ctrlpanel_at 1 disk; or __ctrlpanel_at 1 pv; or __ctrlpanel_at 1 vg; or __ctrlpanel_at 1 lv' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 1 disk mount; or __ctrlpanel_at 2 disk mount; or __ctrlpanel_at 3 disk mount; or __ctrlpanel_at 4 disk mount' -l boot -d 'Add an /etc/fstab line too'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a container -d 'Containers and VMs'
complete -c ctrlpanel -n '__ctrlpanel_at 1 container' -a 'start stop restart policy rm'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a power -d 'Reboot or power off, now or later'
complete -c ctrlpanel -n '__ctrlpanel_at 1 power' -a 'reboot poweroff cancel'
complete -c ctrlpanel -n '__ctrlpanel_at 1 service' -a limits -d 'Set memory, CPU, tasks, nice, open files'
complete -c ctrlpanel -n '__ctrlpanel_at 1 service' -a 'start stop restart' -d 'Now; start and stop roll back'
complete -c ctrlpanel -n '__ctrlpanel_cmd service limits' -a 'memory cpu tasks nice nofile'
complete -c ctrlpanel -n '__ctrlpanel_at 2 fw add' -a 'allow deny reject limit'
complete -c ctrlpanel -n '__ctrlpanel_at 1 fstab; or __ctrlpanel_at 1 fw; or __ctrlpanel_cmd pkg search; or __ctrlpanel_cmd pkg repos; or __ctrlpanel_at 2 pkg recommended' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a preload -d 'Preload libraries, loader variables, hidden processes'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a temps -d 'Every temperature sensor, its level and limits'
complete -c ctrlpanel -n '__ctrlpanel_at 1 temps' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a smart -d 'SMART health of every drive; self-tests'
complete -c ctrlpanel -n '__ctrlpanel_at 1 smart' -a 'test abort on' -d 'subcommand'
complete -c ctrlpanel -n '__ctrlpanel_at 1 smart; or __ctrlpanel_at 2 smart test; or __ctrlpanel_at 2 smart abort; or __ctrlpanel_at 2 smart on' -a '(ls /sys/block 2>/dev/null | sed -n \'s/^\\(nvme[0-9]*\\)n[0-9]*$/\\1/p; /^sd[a-z]*$/p\' | sort -u)' -d 'drive'
complete -c ctrlpanel -n '__ctrlpanel_at 3 smart test' -a 'short long' -d 'self-test'
complete -c ctrlpanel -n '__ctrlpanel_at 1 smart; or __ctrlpanel_at 2 smart; and not __fish_seen_subcommand_from test abort on' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 1 smart; or __ctrlpanel_at 2 smart; and not __fish_seen_subcommand_from test abort on' -l wake -d 'read a spun-down drive too'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a troubleshoot -d 'What is wrong right now, worst first'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a investigate -d 'A time line, commands, files, indicators and the evidence'
complete -c ctrlpanel -n '__ctrlpanel_at 1 investigate' -a timeline -d 'What happened, on one line of time'
complete -c ctrlpanel -n '__ctrlpanel_at 1 investigate' -a bodyfile -d 'Every file\'s times, for mactime'
complete -c ctrlpanel -n '__ctrlpanel_at 1 investigate' -a commands -d 'The shell histories'
complete -c ctrlpanel -n '__ctrlpanel_at 1 investigate' -a files -d 'Files that deserve a look'
complete -c ctrlpanel -n '__ctrlpanel_at 1 investigate' -a file -d 'One file in depth'
complete -c ctrlpanel -n '__ctrlpanel_at 1 investigate' -a sweep -d 'Look for known indicators'
complete -c ctrlpanel -n '__ctrlpanel_at 1 investigate' -a collect -d 'Copy the evidence into one archive'
complete -c ctrlpanel -n '__ctrlpanel_at 1 investigate' -a list -d 'The evidence archives'
complete -c ctrlpanel -n '__ctrlpanel_at 1 investigate' -a verify -d 'Check an archive'
complete -c ctrlpanel -n '__ctrlpanel_at 2 investigate timeline; or __ctrlpanel_at 3 investigate timeline' -a '1h 6h 1d 3d 7d csv'
complete -c ctrlpanel -n '__ctrlpanel_cmd investigate; and __fish_seen_subcommand_from collect' -a 'case by why files secrets'
complete -c ctrlpanel -n '__ctrlpanel_cmd investigate; and __fish_seen_subcommand_from file sweep collect list verify' -F
complete -c ctrlpanel -n '__ctrlpanel_cmd investigate; and not __fish_seen_subcommand_from bodyfile' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_cmd investigate; and __fish_seen_subcommand_from commands' -l all -d 'Every command'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a guide -d 'What each page is for, with references'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a controls -d 'Security controls: auditd, AppArmor, SELinux, fail2ban, AIDE'
complete -c ctrlpanel -n '__ctrlpanel_cmd controls; and not __fish_seen_subcommand_from install get-samples add pick watch rule stig privileged syscalls-on remove on off unban update' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 1 controls' -a 'list install auditd fail2ban aide'
complete -c ctrlpanel -n '__ctrlpanel_at 2 controls install' -a 'auditd apparmor fail2ban aide'
complete -c ctrlpanel -n '__ctrlpanel_at 2 controls auditd' -a 'summary rules mine files samples get-samples add pick watch rule stig privileged syscalls-on remove'
complete -c ctrlpanel -n '__ctrlpanel_at 3 controls auditd rule' -a 'add remove'
complete -c ctrlpanel -n '__ctrlpanel_at 2 controls fail2ban' -a 'jails on off unban'
complete -c ctrlpanel -n '__ctrlpanel_at 2 controls aide' -a 'rules check update'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a autostart -d 'Open the panel on SSH logins'
complete -c ctrlpanel -n '__ctrlpanel_at 1 autostart' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 1 autostart' -a 'status on off me allowed'
complete -c ctrlpanel -n '__ctrlpanel_at 2 autostart me' -a 'on off'
complete -c ctrlpanel -n '__fish_seen_subcommand_from autostart; and __fish_seen_subcommand_from on allowed' -a '(__fish_complete_users)'
complete -c ctrlpanel -n '__ctrlpanel_cmd troubleshoot; and not __fish_seen_subcommand_from on off every keep' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 1 troubleshoot' -a history -d 'Performance history (sysstat)'
complete -c ctrlpanel -n '__ctrlpanel_at 2 troubleshoot history' -a 'days on off every keep today yesterday'
complete -c ctrlpanel -n '__ctrlpanel_at 3 troubleshoot history every' -a '1 2 5 10 15 20 30 60'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a scan -d 'Rootkit scan'
complete -c ctrlpanel -n '__ctrlpanel_at 1 scan' -a deep -d 'Every PID and port probed, packages verified'
complete -c ctrlpanel -n '__ctrlpanel_at 1 scan; or __ctrlpanel_at 2 scan deep' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a modules -d 'Kernel modules: settings, problems, what could load'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a completions -d 'Print a shell completion script'
complete -c ctrlpanel -n '__ctrlpanel_at 0' -a manpage -d 'Print the manual page'

# Arguments
complete -c ctrlpanel -n '__ctrlpanel_cmd fix' -a '(__ctrlpanel_checks)'
complete -c ctrlpanel -n '__ctrlpanel_at 1 rollback' -a '(__ctrlpanel_changes)'
complete -c ctrlpanel -n '__ctrlpanel_at 1 cleanup' -a run -d 'Preview and run one clean-up task'
complete -c ctrlpanel -n '__ctrlpanel_at 2 cleanup run' -a 'pkg-cache orphans old-kernels journal tmp crash-dumps rotated-logs containers snap-revisions journal-size dpkg-configs flatpak-unused thumbnails dev-caches trash'
complete -c ctrlpanel -n '__ctrlpanel_at 1 completions' -a 'bash zsh fish'
complete -c ctrlpanel -n '__ctrlpanel_at 1 preload' -a off -d 'Turn /etc/ld.so.preload off'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a list -d 'Interfaces and who configures them'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a show -d 'One interface, with its tool\'s view'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a set -d 'Change its IPv4 settings'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a add -d 'Configure an unconfigured interface'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a edit -d 'Edit the file behind it'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a remove -d 'Remove its configuration'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a up -d 'Bring it up'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a down -d 'Bring it down'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a bridge -d 'Make a bridge of interfaces'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a bond -d 'Make a bond of interfaces'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a diagnose -d 'Check an interface layer by layer'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a speed -d 'Speed test'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a path -d 'Loss and latency per hop'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a compare -d 'Every interface side by side'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a lan -d 'iperf3 test with another machine'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a tcp -d 'TCP health per connection'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a history -d 'Past tests'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a usage -d 'Traffic per interface from the samples'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a alerts -d 'Alert rules and their state'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a monitor -d 'Network monitoring on or off'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a sample -d 'Take one sample now'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a egress -d 'Programs that connect out, and where to'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a metrics -d 'The metrics for Prometheus'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a capture -d 'Capture packets, or read a capture file'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a connections -d 'Every connection now, or as each opens and closes'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a geoip -d 'Where addresses are, from GeoIP databases'
complete -c ctrlpanel -n '__ctrlpanel_at 1 net' -a whois -d 'The registry record of an address, AS or domain'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from geoip' -a 'update remove'
# an interface, any or read come first, if at all; after filter, the words of a filter
complete -c ctrlpanel -n '__ctrlpanel_at 2 net capture' -a '(path basename /sys/class/net/*) any read'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from capture; and not __fish_seen_subcommand_from filter; and not contains -- (commandline -opc)[-1] read write seconds count snap size' -a 'count quiet whole filter'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from capture; and not __fish_seen_subcommand_from filter read; and not contains -- (commandline -opc)[-1] write seconds count snap size' -a 'seconds snap size write promisc'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from capture; and contains -- (commandline -opc)[-1] read write' -F
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from capture; and __fish_seen_subcommand_from filter; and not contains -- (commandline -opc)[-1] host net port portrange' -a 'host net port portrange src dst and or not tcp udp icmp icmp6 arp ip ip6 dns mdns llmnr tls http ssh dhcp ntp quic mysql postgresql redis mqtt ftp wireguard openvpn snmp stun bittorrent ssdp netbios'
complete -c ctrlpanel -n '__ctrlpanel_at 2 net connections' -a 'all watch filter'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from connections; and __fish_seen_subcommand_from watch; and not __fish_seen_subcommand_from filter; and not test (commandline -opc)[-1] = seconds' -a 'all seconds packets hook filter'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from connections; and test (commandline -opc)[-1] = packets' -a '(path basename /sys/class/net/*) any'
complete -c ctrlpanel -n '__ctrlpanel_at 3 net connections all' -a filter
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from connections; and __fish_seen_subcommand_from filter' -a 'process: pid: unit: user: container: port: sport: dport: host: src: dst: state: proto: app: name: sni: domain: iface: vlan: where: is:out is:in is:local is:ipv6 state:new state:open state:idle state:ending state:closed state:failed proto:tcp proto:udp app:dns app:mdns app:llmnr app:tls app:http app:ssh app:dhcp app:ntp app:quic app:mysql app:postgresql app:redis app:mqtt app:ftp app:wireguard app:openvpn app:snmp app:stun app:bittorrent app:ssdp app:netbios not'
complete -c ctrlpanel -n '__ctrlpanel_at 2 net monitor' -a 'status on off keep prometheus textfile'
complete -c ctrlpanel -n '__ctrlpanel_at 3 net monitor prometheus' -a 'on off'
complete -c ctrlpanel -n '__ctrlpanel_at 2 net metrics' -a '--http'
complete -c ctrlpanel -n '__ctrlpanel_at 2 net alerts' -a 'log add remove'
complete -c ctrlpanel -n '__ctrlpanel_at 3 net alerts add' -a 'rate errors drops down flap gateway dns internet egress'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from usage' -a '(path basename /sys/class/net/*) range 1h 6h 24h 7d 30d'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from diagnose speed path lan compare' -a '(path basename /sys/class/net/*) target'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from speed' -a 'server size small normal large streams'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from lan' -a 'serve port seconds streams reverse'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from diagnose speed path compare lan tcp history usage alerts monitor sample egress capture connections geoip whois; and not __fish_seen_subcommand_from add remove on off keep prometheus textfile update' -l json -d 'JSON output'
# after the new device's name: the members, then a bond's mode and the addressing
complete -c ctrlpanel -n '__ctrlpanel_at 3 net bridge; or __ctrlpanel_at 3 net bond' -a '(path basename /sys/class/net/*) mode active-backup balance-rr balance-xor broadcast 802.3ad balance-tlb balance-alb dhcp static none gw dns'
# interface names: the last part of each entry of /sys/class/net (path is a builtin since fish
# 3.5)
complete -c ctrlpanel -n '__ctrlpanel_at 2 net show; or __ctrlpanel_at 2 net set; or __ctrlpanel_at 2 net add; or __ctrlpanel_at 2 net edit; or __ctrlpanel_at 2 net remove; or __ctrlpanel_at 2 net up; or __ctrlpanel_at 2 net down' -a '(path basename /sys/class/net/*)'
complete -c ctrlpanel -n '__ctrlpanel_at 3 net set; or __ctrlpanel_at 3 net add' -a 'dhcp static'
complete -c ctrlpanel -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from set add; and __fish_seen_subcommand_from dhcp static' -a 'gw dns mtu ipv6 addr6 gw6 routes' -d 'setting'
complete -c ctrlpanel -n '__ctrlpanel_at 1 apps' -a show -d 'One app: units, ports, configuration files'
complete -c ctrlpanel -n '__ctrlpanel_at 1 apps' -a stats -d 'What it is doing: figures, findings, lists'
complete -c ctrlpanel -n '__ctrlpanel_at 1 apps' -a act -d 'An action on a row of its stats'
complete -c ctrlpanel -n '__ctrlpanel_at 1 apps' -a setup -d 'Turn on a status page or control socket'
complete -c ctrlpanel -n '__ctrlpanel_at 3 apps act' -a 'kill-query kill cancel terminate drain maint ready flush deliver hold release delete freeze thaw flush-cache reload sick auto unban kick close-share stop start purge'
complete -c ctrlpanel -n '__ctrlpanel_at 3 apps setup' -a 'status-page control'
complete -c ctrlpanel -n '__ctrlpanel_cmd apps stats' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 1 apps' -a check -d 'Run its configuration check'
complete -c ctrlpanel -n '__ctrlpanel_at 1 apps' -a edit -d 'Edit a configuration file, check, reload'
complete -c ctrlpanel -n '__ctrlpanel_at 1 apps' -a reload -d 'Check, then reload'
# app ids: the first column of the app list
complete -c ctrlpanel -n '__ctrlpanel_at 2 apps show; or __ctrlpanel_at 2 apps stats; or __ctrlpanel_at 2 apps act; or __ctrlpanel_at 2 apps setup; or __ctrlpanel_at 2 apps check; or __ctrlpanel_at 2 apps edit; or __ctrlpanel_at 2 apps reload' -a '(command ctrlpanel apps 2>/dev/null | awk \'{ print $1 }\')'
complete -c ctrlpanel -n '__ctrlpanel_at 1 modules' -a idle -d 'What uses each loaded module; the idle ones'
complete -c ctrlpanel -n '__ctrlpanel_cmd modules idle' -l all -d 'Every loaded module'
complete -c ctrlpanel -n '__ctrlpanel_cmd modules idle; or __ctrlpanel_cmd modules tree' -l json -d 'JSON output'
complete -c ctrlpanel -n '__ctrlpanel_at 1 modules' -a block -d 'Stop a module from loading'
complete -c ctrlpanel -n '__ctrlpanel_at 1 modules' -a unblock -d 'Let a blocked module load again'
complete -c ctrlpanel -n '__ctrlpanel_at 1 modules' -a tree -d 'What a module requires and what uses it'
complete -c ctrlpanel -n '__ctrlpanel_at 1 modules' -a add -d 'Load a module now and/or at every boot'
complete -c ctrlpanel -n '__ctrlpanel_cmd modules add' -l now -d 'Load it now'
complete -c ctrlpanel -n '__ctrlpanel_cmd modules add' -l boot -d 'Load it at every boot'
complete -c ctrlpanel -n '__ctrlpanel_at 1 modules' -a 'load unload' -d 'Load or unload a module now'
# modules from the full list whose state column says loaded, can (load) or blacklisted
complete -c ctrlpanel -n '__ctrlpanel_at 2 modules block' -a '(command ctrlpanel modules --all 2>/dev/null | awk \'NF >= 3 && $2 ~ /^(loaded|can|blacklisted)$/ { print $1 }\')'
# what ctrlpanel's own modprobe.d file blacklists: the only blocks it lifts
complete -c ctrlpanel -n '__ctrlpanel_at 2 modules unblock' -a '(awk \'$1 == "blacklist" { print $2 }\' /etc/modprobe.d/60-ctrlpanel-hardening.conf 2>/dev/null)'

# startup
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a boot -d 'Boot time, slowest units, boot loader'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a enable -d 'Start a unit at boot'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a disable -d 'Stop starting a unit at boot'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a mask -d 'Block a unit from starting at all'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a unmask -d 'Lift the block on a unit'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a on -d 'Turn a startup item on'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a off -d 'Turn a startup item off'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a target -d 'Boot into the desktop or the console'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a timeout -d 'GRUB boot menu timeout'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a param -d 'Add or remove a kernel parameter'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a entries -d 'Boot entries and the default one'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a default -d 'Boot this entry by default'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a guests -d 'VMs and containers that start with the host'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a guest -d 'Start a VM or container at boot, or not'
complete -c ctrlpanel -n '__ctrlpanel_at 1 startup' -a order -d 'Startup order of a VM or container'
# One rule per subcommand. The condition is in double quotes, so $s is filled in now and each
# rule names its own subcommand.
for s in enable disable mask unmask
    complete -c ctrlpanel -n "__ctrlpanel_at 2 startup $s" -a '(__ctrlpanel_units)'
end
for s in on off
    complete -c ctrlpanel -n "__ctrlpanel_at 2 startup $s" -a '(__ctrlpanel_ids "VMs and containers" startup)'
end
complete -c ctrlpanel -n '__ctrlpanel_at 2 startup target' -a 'graphical multi-user'
complete -c ctrlpanel -n '__ctrlpanel_at 2 startup param' -a 'add remove'
complete -c ctrlpanel -n '__ctrlpanel_at 2 startup default' -a '(__ctrlpanel_ids "" startup entries)'
complete -c ctrlpanel -n '__ctrlpanel_at 2 startup guest' -a 'on off'
complete -c ctrlpanel -n '__ctrlpanel_at 3 startup guest on; or __ctrlpanel_at 3 startup guest off' -a '(__ctrlpanel_ids "" startup guests)'
complete -c ctrlpanel -n '__ctrlpanel_at 2 startup order' -a '(__ctrlpanel_ids "" startup guests)'
