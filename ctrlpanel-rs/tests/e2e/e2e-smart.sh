#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# SMART on a real kernel: a QEMU guest with a SATA, an NVMe and a SCSI disk (qemu_vm.py with
# CTRLPANEL_VM_DISKS=3x1G and CTRLPANEL_VM_DISK_BUS=sata,nvme,scsi; serial numbers ctrlpanel-1, -2
# and -3) and smartmontools. QEMU's SATA disk answers SMART (attributes, a temperature, self-tests
# that finish at once, SMART off and on); its NVMe controller has a health log and an hwmon
# temperature sensor but no self-tests; its SCSI disk has no SMART. ctrlpanel must read each for
# what it is, run and refuse self-tests accordingly, turn SMART on (and roll it back), take the
# SATA disk's temperature from SMART and the NVMe one's from hwmon only, and, where the kernel has
# drivetemp, offer it and load it.
#   sh e2e-smart.sh [path to ctrlpanel]
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
has() { if printf '%s' "$1" | grep -qF -- "$2"; then ok "$3"; else bad "$3: no '$2'"; fi; }
hasnt() { if printf '%s' "$1" | grep -qF -- "$2"; then bad "$3: '$2' is there"; else ok "$3"; fi; }
code() { if [ "$1" = "$2" ]; then ok "$3"; else bad "$3: exit $1, wanted $2"; fi; }
section() { echo; echo "== $1"; }
plain() { sed 's/\x1b\[[0-9;]*m//g'; }
O=/tmp/e2e-smart; mkdir -p $O
export TERM=dumb

by_serial() { lsblk -dno NAME,SERIAL | awk -v s="$1" '$2 == s { print $1; exit }'; }
SATA=$(by_serial ctrlpanel-1) NVB=$(by_serial ctrlpanel-2) SCSI=$(by_serial ctrlpanel-3)
NV=${NVB%n*}
if [ -z "$SATA" ] || [ -z "$NVB" ] || [ -z "$SCSI" ]; then echo "needs disks with serials ctrlpanel-1 (SATA), -2 (NVMe), -3 (SCSI): found '$SATA' '$NVB' '$SCSI'"; exit 2; fi
command -v smartctl >/dev/null || { echo "needs smartctl (smartmontools)"; exit 2; }
echo "     SATA $SATA, NVMe $NV ($NVB), SCSI $SCSI; $(smartctl --version | head -1)"
smartctl -s on /dev/$SATA >/dev/null 2>&1

section "ctrlpanel smart: every drive"
# a fresh QEMU drive has logged no self-test: said so, then one is run outside the panel
# (QEMU finishes it at once) for the checks below that read it
if ! smartctl -l selftest /dev/$SATA | grep -q '^# *1 '; then
    has "$($CP smart 2>&1 | plain | grep "^$SATA ")" "none logged" "SATA: no self-test logged yet, said so"
    smartctl -t short /dev/$SATA >/dev/null 2>&1
    n=0; until smartctl -l selftest /dev/$SATA | grep -q '^# *1 ' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
fi
L=$($CP smart 2>&1 | plain); rc=$?; echo "$L" > $O/smart.txt
row() { printf '%s\n' "$L" | grep "^$1 "; }
code $rc 0 "exit 0: no drive is failing"
has "$(row $SATA)" "passed" "SATA: the drive's own verdict"
has "$(row $SATA)" "°C" "SATA: its temperature"
has "$(row $SATA)" "short: completed without error" "SATA: its last self-test"
has "$(row $NV)" "passed" "NVMe: listed once, by its controller"
if [ "$(printf '%s\n' "$L" | grep -c "^$NVB ")" = 0 ]; then ok "NVMe: not again by its namespace"; else bad "NVMe listed by its namespace too"; fi
has "$(row $NV)" " 0%" "NVMe: wear (percentage used)"
has "$(row $SCSI)" "no SMART" "SCSI: no SMART, said so"
hasnt "$L" "vda" "the virtio disks are left out"
J=$($CP smart --json 2>&1); echo "$J" > $O/smart.json
F=$(printf '%s' "$J" | python3 -c 'import json,sys
for d in json.load(sys.stdin): print(d["name"], d["protocol"], d["level"], d["can_test"], d["celsius"] is not None)')
has "$F" "$SATA ATA ok True True" "--json: SATA, level ok, runs self-tests, a temperature"
has "$F" "$NV NVMe ok False True" "--json: NVMe, no self-tests (QEMU's has none)"
has "$F" "$SCSI SCSI ok None False" "--json: SCSI, no temperature (smartctl's 0 is no reading)"

section "one drive"
D=$($CP smart $SATA 2>&1 | plain); echo "$D" > $O/sata.txt
has "$D" "/dev/$SATA  CTRLPANEL-SATA-1  (ATA" "what it is"
has "$D" "health: passed (the drive's own check)" "its verdict"
has "$D" "Reallocated_Sector_Ct" "every attribute"
has "$D" "a short self-test takes about" "the drive's own estimate of a self-test"
has "$D" "Self-tests, newest first" "the self-test log"
D=$($CP smart /dev/$NVB 2>&1 | plain); echo "$D" > $O/nvme.txt
has "$D" "NVMe health log" "NVMe, named by its namespace's path: the health log"
has "$D" "available spare" "  its fields"
E=$($CP smart vda 2>&1); rc=$?
code $rc 1 "a virtio disk is refused"
has "$E" "isn't a drive SMART can read here" "  with why"

section "self-tests"
count() { $CP smart --json 2>/dev/null | python3 -c "import json,sys; print(next(len(d['tests']) for d in json.load(sys.stdin) if d['name'] == '$SATA'))"; }
n0=$(count)
P=$($CP smart test $SATA short --dry-run 2>&1 | plain)
has "$P" "smartctl -t short /dev/$SATA" "the preview names the command"
has "$P" "it says this takes about" "  and how long the drive says it takes"
$CP smart test $SATA short --yes >$O/test.txt 2>&1; rc=$?
code $rc 0 "a short self-test starts"
sleep 2
n1=$(count)
if [ "$n1" -gt "$n0" ]; then ok "the drive logged it ($n0 → $n1 entries; QEMU finishes at once)"; else bad "self-test log: $n0 → $n1"; fi
E=$($CP smart test $NV short --yes 2>&1); rc=$?
code $rc 1 "NVMe without self-tests: refused"
has "$E" "doesn't run self-tests" "  with why"
E=$($CP smart test $SCSI short --yes 2>&1); rc=$?
code $rc 1 "SCSI without SMART: refused"
E=$($CP smart test $SATA medium 2>&1); rc=$?
code $rc 1 "a kind that isn't short or long: refused"
E=$($CP smart abort $SATA --yes 2>&1); rc=$?
code $rc 1 "abort with nothing running: refused"
has "$E" "no self-test is running" "  with why"

section "SMART off and on"
# QEMU turns SMART off (it stops answering SMART reads) but its identify data still says on, and
# it answers the SMART DISABLE itself with an error: the panel must say the reads fail and let
# smart on bring them back. (A rollback of smart on runs smartctl -s off, which QEMU fails the
# same way, so it isn't tried here; the unit tests cover the plan.)
smartctl -s off /dev/$SATA >/dev/null 2>&1
L=$($CP smart 2>&1 | plain)
has "$(printf '%s\n' "$L" | grep "^$SATA ")" "SMART reads failed" "turned off underneath: the failed reads named"
D=$($CP smart $SATA 2>&1 | plain)
has "$D" "the drive didn't answer SMART reads" "  and in its details, as a note"
P=$($CP smart on $SATA --dry-run 2>&1 | plain)
has "$P" "smartctl -s on -S on /dev/$SATA" "smart on: the preview"
$CP smart on $SATA --yes >$O/on.txt 2>&1; rc=$?
code $rc 0 "smart on"
has "$(smartctl -H /dev/$SATA)" "PASSED" "  the drive answers SMART again"
has "$($CP smart 2>&1 | plain | grep "^$SATA ")" "passed" "  and the panel reads it"
E=$($CP smart on $SATA --yes 2>&1); rc=$?
code $rc 1 "on again: refused, it is on and answering"
has "$E" "SMART is on already" "  with why"
E=$($CP smart on $NV --yes 2>&1); rc=$?
code $rc 1 "on for NVMe: refused (always on)"

section "temperatures"
T=$($CP temps 2>&1 | plain); echo "$T" > $O/temps.txt
has "$(printf '%s\n' "$T" | grep "^$SATA ")" "smartctl" "the SATA disk's temperature comes from SMART"
has "$T" "hot 60: the drive-reported operating maximum" "  with the disk-drive rule of thumb (QEMU gives no SCT limits)"
if grep -qx nvme /sys/class/hwmon/*/name 2>/dev/null; then
  has "$(printf '%s\n' "$T" | grep "^$NV ")" " nvme" "the NVMe drive's from its hwmon sensor"
else
  # CONFIG_NVME_HWMON is off in some kernels (AlmaLinux 9's): SMART's reading is the one there is
  echo "     (no nvme hwmon sensor: this kernel is built without CONFIG_NVME_HWMON)"
  has "$(printf '%s\n' "$T" | grep "^$NV ")" "smartctl" "the NVMe drive's from SMART, with no hwmon sensor"
fi
if [ "$(printf '%s\n' "$T" | grep -c "^$NV")" = 1 ]; then ok "  and only once"; else bad "NVMe temperature listed $(printf '%s\n' "$T" | grep -c "^$NV") times"; fi
hasnt "$T" "sensors-detect" "no motherboard hint in a VM"
if modinfo -n drivetemp >/dev/null 2>&1; then
  has "$T" "$SATA: no live temperature sensor. The drivetemp module" "drivetemp exists: offered for the SATA disk"
  $CP modules add drivetemp --yes >$O/drivetemp.txt 2>&1; rc=$?
  code $rc 0 "modules add drivetemp"
  if [ -e /sys/module/drivetemp ] && [ -f /etc/modules-load.d/ctrlpanel-drivetemp.conf ]; then ok "  loaded, and at boot"; else bad "drivetemp: loaded $(ls -d /sys/module/drivetemp 2>/dev/null), boot file $(ls /etc/modules-load.d/ 2>/dev/null)"; fi
  sleep 1
  T=$($CP temps 2>&1 | plain); echo "$T" > $O/temps-drivetemp.txt
  hasnt "$T" "no live temperature sensor" "  no longer offered"
  if grep -qx drivetemp /sys/class/hwmon/*/name 2>/dev/null; then
    has "$(printf '%s\n' "$T" | grep "^$SATA ")" "drivetemp" "  the SATA disk's temperature now from drivetemp"
    if [ "$(printf '%s\n' "$T" | grep -c "^$SATA ")" = 1 ]; then ok "  and not again from SMART"; else bad "SATA temperature listed twice"; fi
  else
    echo "     (drivetemp loaded but made no sensor for QEMU's disk: it needs SCT or SMART attribute 194)"
    has "$(printf '%s\n' "$T" | grep "^$SATA ")" "smartctl" "  still from SMART"
  fi
  $CP rollback latest --yes >/dev/null 2>&1
  [ -e /sys/module/drivetemp ] && bad "the rollback left drivetemp loaded" || ok "a rollback unloads it and removes the boot file"
else
  echo "     (no drivetemp module in this kernel; Ubuntu ships it in linux-modules-extra)"
  hasnt "$T" "no live temperature sensor" "no drivetemp offered where the kernel has none"
fi

section "Troubleshoot and the report"
R=$($CP report hardware 2>&1 | plain); echo "$R" > $O/report.md
has "$R" "### Drives (SMART)" "the report's drive table"
has "$R" "| /dev/$SATA | CTRLPANEL-SATA-1 | passed |" "  the SATA disk, passed"
has "$R" "| Powered on | Bad sectors | Wear | Last self-test |" "  with the columns"
has "$R" "| /dev/$SCSI |" "  the SCSI disk too"
X=$($CP troubleshoot 0 2>&1 | plain); echo "$X" > $O/troubleshoot.txt
hasnt "$X" "Disk health (SMART)" "Troubleshoot: nothing about healthy drives"

echo
echo "passed $pass, failed $fail"
[ $fail = 0 ]
