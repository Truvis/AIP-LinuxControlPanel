#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The console keyboard (`ctrlpanel system keymap`) as root in a virtual machine: a container has no
# console. On Debian and Ubuntu it is /etc/default/keyboard, which console-setup applies, elsewhere
# localectl's. Set, shown, applied to the console, rolled back; a layout there isn't is refused.
#   sh e2e-keyboard.sh [path to ctrlpanel]
CP=${1:-/work/ctrlpanel}; pass=0; fail=0
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then echo "  ok    $d"; pass=$((pass+1)); else echo "  FAIL  $d"; fail=$((fail+1)); fi; }
keymap() { "$CP" system | awk '/keymap/ {print $2}'; }
# what the key right of P sends on the first console (keymaps(5), keycode 26: bracketleft, or udiaeresis)
key26() { dumpkeys -C /dev/tty1 2>/dev/null | awk '$1 == "keycode" && $2 == 26 {print $4; exit}'; }

echo "== the console keyboard"
if command -v apt-get >/dev/null; then
    f=/etc/default/keyboard
    if [ ! -e $f ]; then
        "$CP" system keymap de --yes >/tmp/k0 2>&1; rc=$?
        check "without console-setup: refused, naming the package" sh -c "[ $rc != 0 ] && grep -q 'pkg install console-setup' /tmp/k0"
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q console-setup kbd >/tmp/apt 2>&1
    fi
else
    f=/etc/vconsole.conf; touch $f
fi
cp $f /tmp/k.before; was=$(keymap); [ "$was" = de ] && { "$CP" system keymap us --yes >/dev/null; cp $f /tmp/k.before; was=us; }
echo "  now: ${was:-none} ($f)"
"$CP" system keymap de --yes >/tmp/k1 2>&1; rc=$?
check "set to de" [ $rc = 0 ]; [ $rc = 0 ] || cat /tmp/k1
check "ctrlpanel shows it" [ "$(keymap)" = de ]
check "the system's own file has it" grep -qE '^(XKBLAYOUT|KEYMAP)="?de"?$' $f
if command -v setupcon >/dev/null; then
    setupcon -k --force >/dev/null 2>&1 </dev/tty1
    check "the console has the German layout ($(key26))" [ "$(key26)" = udiaeresis -o "$(key26)" = +udiaeresis ]
fi
"$CP" system keymap nosuchmap --yes >/tmp/k2 2>&1; rc=$?
check "a layout there isn't is refused" [ $rc != 0 ]
check "  and changes nothing" [ "$(keymap)" = de ]
"$CP" rollback latest --yes >/tmp/k3 2>&1
check "rolled back" [ "$(keymap)" = "$was" ]
check "  the file as it was" cmp -s $f /tmp/k.before
echo; echo "$pass passed, $fail failed"
[ $fail = 0 ]
