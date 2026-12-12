#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Security › Controls against a booted machine: fail2ban installed with the sshd jail on (where
# its repositories have it), a ban lifted and put back by a rollback, a jail turned on, off and
# back, a jail that doesn't exist refused, a broken one rolled back; AIDE installed with its
# database, a new file found, accepted as the baseline, and the old baseline back after a
# rollback; on a machine with its own kernel, auditd's sample rule sets added, loaded, removed
# and rolled back, and (with --stig) the STIG set. Run as root in a booted test container or VM:
#   bash e2e-controls.sh [CTRLPANEL] [--stig]
set -u
BIN=${1:-/work/ctrlpanel}
STIG=0; [[ " $* " == *" --stig "* ]] && STIG=1
pass=0; fail=0; skip=0
ok() { echo "PASS $*"; pass=$((pass + 1)); }
bad() { echo "FAIL $*"; fail=$((fail + 1)); }
skp() { echo "SKIP $*"; skip=$((skip + 1)); }
has() { if grep -qF -- "$2" <<<"$1"; then ok "$3"; else bad "$3: no '$2' in: $(head -c 400 <<<"$1")"; fi; }
hasnt() { if grep -qF -- "$2" <<<"$1"; then bad "$3: '$2' found"; else ok "$3"; fi; }
# apply a change; ID gets its change id for a rollback
ID=
change() {
  local out; out=$("$BIN" "$@" --yes 2>&1); local rc=$?
  ID=$(grep -o 'ctrlpanel rollback [A-Za-z0-9_.-]*' <<<"$out" | head -1 | awk '{print $3}')
  LAST=$out
  return $rc
}
rollback() { "$BIN" rollback "$1" --yes >/dev/null 2>&1; }
container=0; systemd-detect-virt --container -q 2>/dev/null && container=1

# ---------------------------------------------------------------- overview
j=$("$BIN" controls --json)
n=$(python3 -c 'import json,sys; print(len(json.load(sys.stdin)))' <<<"$j" 2>/dev/null)
[ "$n" = 5 ] && ok "the overview lists five controls" || bad "the overview: $n controls"
if [ $container = 1 ]; then
  has "$("$BIN" controls)" "the container host's" "auditd, AppArmor and SELinux are the host's in a container"
fi

# ---------------------------------------------------------------- fail2ban
if ! command -v fail2ban-client >/dev/null; then
  if change controls install fail2ban; then
    ok "fail2ban installed"
  elif grep -q EPEL <<<"$LAST"; then
    ok "fail2ban refused with the EPEL hint where the repositories lack it"
  elif grep -q "couldn't be read" <<<"$LAST"; then
    skp "the package repositories can't be reached here, and the refusal says so"
  else
    bad "fail2ban install: $(tail -3 <<<"$LAST")"
  fi
fi
if command -v fail2ban-client >/dev/null && fail2ban-client ping >/dev/null 2>&1; then
  f=$("$BIN" controls fail2ban)
  if command -v sshd >/dev/null || [ -x /usr/sbin/sshd ]; then
    has "$f" "sshd" "the sshd jail runs"
    if [ ! -e /var/log/auth.log ] && [ ! -e /var/log/secure ] && [ -e /etc/fail2ban/jail.d/60-ctrlpanel-sshd.local ]; then
      has "$(cat /etc/fail2ban/jail.d/60-ctrlpanel-sshd.local)" "backend = systemd" "no auth log: the sshd jail reads the journal"
    fi
    # a ban lifted, and put back by the rollback
    fail2ban-client set sshd banip 203.0.113.9 >/dev/null
    has "$("$BIN" controls fail2ban)" "203.0.113.9" "a banned address is listed"
    change controls fail2ban unban sshd 203.0.113.9 && ok "unban applied" || bad "unban: $(tail -2 <<<"$LAST")"
    hasnt "$(fail2ban-client status sshd)" "203.0.113.9" "the address is let in"
    rollback "$ID"
    has "$(fail2ban-client status sshd)" "203.0.113.9" "the rollback bans it again"
    fail2ban-client set sshd unbanip 203.0.113.9 >/dev/null
  fi
  hasnt "$("$BIN" controls fail2ban unban sshd '203.0.113.9;id' --dry-run 2>&1)" "applied" "an address with shell in it is refused"
  # a jail turned on, off, and back with the rollbacks
  JAIL=
  for c in nginx-http-auth recidive; do
    grep -q "^\[$c\]" /etc/fail2ban/jail.conf 2>/dev/null && { JAIL=$c; break; }
  done
  if [ -n "$JAIL" ] && [ -e "/etc/fail2ban/jail.d/60-ctrlpanel-$JAIL.local" ]; then
    skp "60-ctrlpanel-$JAIL.local is already there (an earlier run's): remove it first"
  elif [ -n "$JAIL" ] && change controls fail2ban on "$JAIL"; then
    on_id=$ID
    has "$(fail2ban-client status)" "$JAIL" "$JAIL turned on runs"
    change controls fail2ban off "$JAIL" && off_id=$ID
    hasnt "$(fail2ban-client status)" "$JAIL" "$JAIL turned off stops"
    rollback "$off_id"
    has "$(fail2ban-client status)" "$JAIL" "rolling back the off turns it on again"
    rollback "$on_id"
    hasnt "$(fail2ban-client status)" "$JAIL" "rolling back the on stops it"
    [ ! -e "/etc/fail2ban/jail.d/60-ctrlpanel-$JAIL.local" ] && ok "and its file is gone" || bad "60-ctrlpanel-$JAIL.local left behind"
  else
    skp "no jail to turn on here (${JAIL:-none}): $(tail -2 <<<"${LAST:-}")"
  fi
  has "$("$BIN" controls fail2ban on nosuchjail --yes 2>&1)" "no jail named nosuchjail" "a jail the configuration lacks is refused"
  # a jail whose filter is missing: fail2ban's own test refuses it, and nothing stays
  printf '[ctrlpanel-broken]\nport = 1\n' > /etc/fail2ban/jail.d/00-rp-broken.conf
  out=$("$BIN" controls fail2ban on ctrlpanel-broken --yes 2>&1)
  has "$out" "rolled back" "a jail with no filter fails fail2ban's test and is rolled back"
  has "$out" "filter" "the failure names the filter"
  [ ! -e /etc/fail2ban/jail.d/60-ctrlpanel-ctrlpanel-broken.local ] && ok "nothing left of it" || bad "its file stayed"
  rm -f /etc/fail2ban/jail.d/00-rp-broken.conf
  fail2ban-client ping >/dev/null 2>&1 && ok "fail2ban still runs" || bad "fail2ban stopped"
else
  skp "fail2ban isn't here"
fi

# ---------------------------------------------------------------- AIDE
aide_db() { [ -e /var/lib/aide/aide.db ] || [ -e /var/lib/aide/aide.db.gz ]; }
if ! command -v aide >/dev/null || ! aide_db; then
  if change controls install aide; then ok "AIDE installed with its database"; else bad "AIDE install: $(tail -3 <<<"$LAST")"; fi
fi
if command -v aide >/dev/null && aide_db; then
  a=$("$BIN" controls aide)
  has "$a" "database  /var/lib/aide/aide.db" "the database is shown"
  hasnt "$a" "by nothing on a schedule" "a check is scheduled"
  echo "ctrlpanel test $(date +%s)" > /etc/rp-aide-new
  out=$("$BIN" controls aide check); rc=$?
  [ $rc = 2 ] && ok "a check that finds a change exits 2" || bad "check exit $rc"
  has "$out" "/etc/rp-aide-new" "the new file is reported"
  change controls aide update && upd=$ID && ok "the database updated" || bad "update: $(tail -3 <<<"$LAST")"
  hasnt "$("$BIN" controls aide check)" "/etc/rp-aide-new" "after the update the file is part of the baseline"
  rollback "$upd"
  has "$("$BIN" controls aide check)" "/etc/rp-aide-new" "the rollback puts the old baseline back"
  rm -f /etc/rp-aide-new
else
  skp "AIDE has no database here"
fi

# ---------------------------------------------------------------- auditd
if [ $container = 1 ]; then
  has "$("$BIN" controls auditd add 43-module-load.rules --yes 2>&1)" "container shares its host's audit system" "audit rules are refused in a container"
  if [ -e /etc/dpkg/dpkg.cfg.d/excludes ] && [ -z "$(ls /usr/share/doc/auditd/examples/rules 2>/dev/null)" ] && command -v auditctl >/dev/null; then
    has "$("$BIN" controls auditd samples)" "get-samples" "missing samples are explained"
    change controls auditd get-samples && ok "the samples came back" || bad "get-samples: $(tail -3 <<<"$LAST")"
    [ -e /usr/share/doc/auditd/examples/rules/30-stig.rules ] && ok "30-stig.rules is there" || bad "no 30-stig.rules"
  fi
else
  command -v auditctl >/dev/null || { change controls install auditd && ok "auditd installed" || bad "auditd install: $(tail -3 <<<"$LAST")"; }
  if auditctl -s 2>/dev/null | grep -q "enabled 2"; then
    skp "the audit rules are locked until reboot"
  else
    if grep -qsE '^-a (task,never|never,task)' /etc/audit/rules.d/*.rules; then
      has "$("$BIN" controls auditd add 43-module-load.rules --dry-run 2>&1)" "turns system-call auditing off" "a task,never rule in rules.d is pointed out (Fedora's default)"
    fi
    s=$("$BIN" controls auditd samples)
    has "$s" "43-module-load.rules" "the sample rule sets are listed"
    change controls auditd add 43-module-load.rules && add=$ID && ok "a sample added" || bad "add: $(tail -3 <<<"$LAST")"
    [ -e /etc/audit/rules.d/43-module-load.rules ] && ok "it is in rules.d" || bad "not in rules.d"
    has "$(auditctl -l)" "init_module" "its rules are loaded"
    change controls auditd remove 43-module-load.rules && rm_id=$ID
    hasnt "$(auditctl -l)" "init_module" "removed, its rules are unloaded"
    rollback "$rm_id"
    has "$(auditctl -l)" "init_module" "rolling the removal back loads them again"
    rollback "$add"
    hasnt "$(auditctl -l)" "init_module" "rolling the addition back unloads them"
    [ ! -e /etc/audit/rules.d/43-module-load.rules ] && ok "and the file is gone" || bad "the file stayed"
    if [ $STIG = 1 ]; then
      before=$(auditctl -l | wc -l)
      change controls auditd stig && ok "the STIG set added" || bad "stig: $(tail -3 <<<"$LAST")"
      after=$(auditctl -l | wc -l)
      [ "$after" -gt "$((before + 20))" ] && ok "the STIG rules are loaded ($before -> $after)" || bad "rules $before -> $after"
      has "$("$BIN" controls auditd files)" "30-stig.rules" "rules.d lists the STIG files"
      stig=$ID
      sum=$("$BIN" controls auditd)
      has "$sum" "Users, groups and passwords" "the summary groups the rules by purpose"
      # the STIG set's 31-privileged.rules only says how to generate its rules
      has "$sum" "31-privileged.rules holds no rules" "the empty privileged file is pointed out"
      change controls auditd privileged && priv=$ID && ok "the privileged-program rules generated" || bad "privileged: $(tail -3 <<<"$LAST")"
      [ "$(auditctl -l | grep -c 'key=privileged')" -gt 2 ] && ok "they are loaded ($(auditctl -l | grep -c 'key=privileged'))" || bad "no privileged rules loaded"
      if auditctl -l | grep -qE '^-a (never,task|task,never)$'; then
        has "$sum" "stops all" "task,never: the summary says nothing is recorded"
        has "$sum" "stopped" "task,never: the groups show stopped"
        change controls auditd syscalls-on && on=$ID && ok "system-call recording turned back on" || bad "syscalls-on: $(tail -3 <<<"$LAST")"
        hasnt "$(auditctl -l)" "never,task" "-a task,never is no longer loaded"
        # a process started now is recorded: the shell forks chmod after the reload
        chmod "$(stat -c %a /etc/passwd)" /etc/passwd; sleep 1
        [ "$(ausearch -k identity -ts recent -c chmod 2>/dev/null | grep -c type=SYSCALL)" -gt 0 ] && ok "a chmod of /etc/passwd is recorded" || bad "no identity record for chmod"
        hasnt "$("$BIN" controls auditd)" "stopped" "no group shows stopped any more"
        rollback "$on"
        has "$(auditctl -l)" "never,task" "rolling it back loads -a task,never again"
      fi
      rollback "$priv"
      [ "$(auditctl -l | grep -c 'key=privileged')" = 0 ] && ok "rolling back unloads the privileged rules" || bad "privileged rules stayed"
      rollback "$stig"
    fi
  fi
fi

echo "controls: $pass passed, $fail failed, $skip skipped"
[ "$fail" -eq 0 ]
