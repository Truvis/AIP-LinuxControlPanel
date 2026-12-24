#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Firewall rules changed in place, on the firewall in charge (ufw, firewalld, or ctrlpanel's own
# rules in raw nftables or iptables): `ctrlpanel fw edit N` with new fields, kept and not kept;
# and for ufw and firewalld, `fw edit N as RULE` on a rule the fields can't describe (an
# interface rule with a quoted comment, a rich rule with logging), and a rule the tool refuses.
#
#   e2e-fw-edit.sh CTRLPANEL
set -u
CP=$1
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $*"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $*"; }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
keep() { printf 'keep\n' | "$CP" "$@" --yes; }
# the number `ctrlpanel fw` gives the rule whose text contains $1
num() { "$CP" fw | grep -F -- "$1" | awk '{print $1}' | head -1; }
listed() { "$CP" fw | grep -qF -- "$1"; }
. /etc/os-release
TOOL=$("$CP" fw | sed -n 's/^rules added to \([a-z]*\):.*/\1/p')
echo "== $PRETTY_NAME: $TOOL"
[ -n "$TOOL" ] || { echo "no firewall in charge"; exit 1; }

# --- with the fields
keep fw add allow 8081 tcp > /tmp/fe1 2>&1
check "add allow 8081/tcp" listed 8081
n=$(num 8081)
keep fw edit "$n" allow 8082 tcp from 192.0.2.0/24 > /tmp/fe2 2>&1
check "edit it to 8082/tcp from 192.0.2.0/24: kept" sh -c "grep -q kept..the.automatic /tmp/fe2"
check "  the new rule is there" listed 8082
check "  and the old one is gone" sh -c "! $CP fw | grep -qF 8081"
n=$(num 8082)
printf 'no\n' | "$CP" fw edit "$n" deny 8083 tcp --yes > /tmp/fe3 2>&1; rc=$?
check "edit it again, not kept: rolled back at once" sh -c "[ $rc = 1 ]"
check "  8082 is back as it was" listed 8082
check "  and 8083 isn't there" sh -c "! $CP fw | grep -qF 8083"
check "refused: an edit that changes nothing" sh -c "! printf 'keep\n' | $CP fw edit $n allow 8082 tcp from 192.0.2.0/24 --yes"
keep fw delete "$(num 8082)" > /dev/null 2>&1

# --- as the tool writes it: rules the fields can't describe
case $TOOL in
  ufw)
    ufw allow in on lo to any port 8090 proto tcp comment 'web test' > /dev/null
    check "a hand-made interface rule with a comment is listed" listed "allow in on lo to any port 8090 proto tcp comment 'web test'"
    n=$(num 8090)
    keep fw edit "$n" as "allow in on lo to any port 8091 proto tcp comment 'web test 2'" > /tmp/fe4 2>&1
    check "fw edit N as: kept" sh -c "grep -q kept..the.automatic /tmp/fe4"
    check "  ufw has the new rule, its comment whole" sh -c "ufw show added | grep -qxF \"ufw allow in on lo to any port 8091 proto tcp comment 'web test 2'\""
    check "  and not the old one" sh -c "! ufw show added | grep -qF 8090"
    n=$(num 8091)
    printf 'keep\n' | "$CP" fw edit "$n" as "allow in on lo to any port notaport proto tcp" --yes > /tmp/fe5 2>&1; rc=$?
    check "a rule ufw refuses: the change fails and is rolled back" sh -c "[ $rc != 0 ] && ufw show added | grep -qF 8091"
    keep fw delete "$(num 8091)" > /tmp/fe6 2>&1
    check "deleting a rule with a quoted comment works" sh -c "! ufw show added | grep -qF 8091"
    ;;
  firewalld)
    R='rule family="ipv4" source address="192.0.2.0/24" port port="8090" protocol="tcp" log prefix="ctrlpanel-test " level="info" accept'
    firewall-cmd --add-rich-rule="$R" > /dev/null && firewall-cmd --permanent --add-rich-rule="$R" > /dev/null
    check "a hand-made rich rule with logging is listed" listed 'port="8090"'
    n=$(num 'port="8090"')
    R2=${R//8090/8091}
    keep fw edit "$n" as "$R2" > /tmp/fe4 2>&1
    check "fw edit N as: kept" sh -c "grep -q kept..the.automatic /tmp/fe4"
    check "  firewalld has the new rich rule, runtime and permanent" sh -c "firewall-cmd --list-rich-rules | grep -qF 'port=\"8091\"' && firewall-cmd --permanent --list-rich-rules | grep -qF 'port=\"8091\"'"
    check "  and not the old one" sh -c "! firewall-cmd --list-rich-rules | grep -qF 'port=\"8090\"' && ! firewall-cmd --permanent --list-rich-rules | grep -qF 'port=\"8090\"'"
    n=$(num 'port="8091"')
    printf 'keep\n' | "$CP" fw edit "$n" as 'rule family="ipv4" port port="8092" protocol="nonsense" accept' --yes > /tmp/fe5 2>&1; rc=$?
    check "a rule firewalld refuses: the change fails and is rolled back" sh -c "[ $rc != 0 ] && firewall-cmd --list-rich-rules | grep -qF 'port=\"8091\"' && firewall-cmd --permanent --list-rich-rules | grep -qF 'port=\"8091\"'"
    keep fw delete "$(num 'port="8091"')" > /dev/null 2>&1
    check "  cleaned up" sh -c "! firewall-cmd --list-rich-rules | grep -qF 8091"
    ;;
  *)
    keep fw add allow 8095 tcp > /dev/null 2>&1
    printf 'keep\n' | "$CP" fw edit "$(num 8095)" as allow 8096 --yes > /tmp/fe7 2>&1; rc=$?
    check "fw edit N as is refused for $TOOL (its rules are the panel's, edited with the fields)" sh -c "[ $rc != 0 ] && grep -q 'edited through the form' /tmp/fe7"
    keep fw delete "$(num 8095)" > /dev/null 2>&1
    ;;
esac

echo "e2e-fw-edit $ID $TOOL: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
