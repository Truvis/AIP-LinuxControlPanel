#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Temperatures against their own hardware's limits, on a real kernel: a QEMU guest booted with
# thermal-zones.asl (CTRLPANEL_VM_ACPI) has three ACPI thermal zones, which the kernel's ACPI
# thermal driver turns into thermal zones with trip points and one acpitz hwmon device. The zones
# sit at 45, 78 and 90 C with hot trip points at 85 or 95 and critical at 100 or 105, so ctrlpanel
# must call them good, warm and hot, say where each limit comes from, raise the hot one in
# Troubleshoot and the report, and leave the others out.
#   sh e2e-temps.sh [path to ctrlpanel]
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
has() { if printf '%s' "$1" | grep -qF -- "$2"; then ok "$3"; else bad "$3: no '$2'"; fi; }
hasnt() { if printf '%s' "$1" | grep -qF -- "$2"; then bad "$3: '$2' is there"; else ok "$3"; fi; }
section() { echo; echo "== $1"; }
plain() { sed 's/\x1b\[[0-9;]*m//g'; }
O=/tmp/e2e-temps; mkdir -p $O

section "the kernel's view"
# the acpitz zones in number order: the guest may have other zones
Z=$(for z in /sys/class/thermal/thermal_zone*; do [ "$(cat $z/type 2>/dev/null)" = acpitz ] && basename $z; done | sort -V)
set -- $Z
if [ $# -ge 3 ]; then ok "three ACPI thermal zones: $*"; else bad "ACPI thermal zones: '$Z' (booted without thermal-zones.aml?)"; echo "passed $pass, failed $fail"; exit 1; fi
Z0=$1 Z1=$2 Z2=$3
for z in $Z0 $Z1 $Z2; do
  printf '     %s %s:' $z "$(($(cat /sys/class/thermal/$z/temp) / 1000)) C"
  for t in /sys/class/thermal/$z/trip_point_*_type; do printf ' %s %s' "$(cat $t)" "$(($(cat ${t%_type}_temp) / 1000))"; done; echo
done
HW=$(for h in /sys/class/hwmon/hwmon*; do [ "$(cat $h/name)" = acpitz ] && echo $h; done | head -1)
# one tempN_input per zone; tempN_crit only where the zone driver offers get_crit_temp (ACPI's
# no longer does on 6.19, so there the critical limit comes from the zone's trip point alone)
if [ -n "$HW" ] && [ -f $HW/temp3_input ]; then ok "the acpitz hwmon device: temp1-3 ($HW$([ -f $HW/temp3_crit ] && echo ', with tempN_crit'))"; else bad "acpitz hwmon: '$HW'"; fi
# TZ00's passive trip needs its _PSL to resolve to a CPU; without it the hot trip (95) is the limit
if grep -qx passive /sys/class/thermal/$Z0/trip_point_*_type; then HOT0=85 HOT0SRC="passive trip point"; else HOT0=95 HOT0SRC="hot trip point"; fi
echo "     $Z0's hot limit should be $HOT0 ($HOT0SRC)"

section "ctrlpanel temps"
T=$($CP temps 2>&1 | plain); echo "$T" > $O/temps.txt
row() { printf '%s\n' "$T" | grep "^acpitz temp$1 "; }
r1=$(row 1) r2=$(row 2) r3=$(row 3)
has "$r1" " 45.0  good" "45 C is good"
has "$r2" " 78.0  warm" "78 C is warm: 10 under the hot trip point"
has "$r3" " 90.0  hot" "90 C is hot: over the hot trip point"
# the WARM, HOT and CRIT columns, five wide
has "$r1" "$(printf ' %5s %5s %5s' "~$((HOT0 - 10))" $HOT0 105)" "zone 0: warm ~$((HOT0 - 10)) (ctrlpanel's margin), hot $HOT0, critical 105"
has "$r3" "$(printf ' %5s %5s %5s' '~75' 85 100)" "zone 2: warm ~75, hot 85, critical 100"
has "$T" "hot 85: the firmware's hot trip point ($Z2 trip_point_" "the hot limit names the zone's trip point"
has "$T" "critical 100: the kernel shuts the machine down here (critical trip point, $Z2 trip_point_" "the critical limit says what happens there"
has "$T" "hot $HOT0: " "zone 0's hot limit: $HOT0SRC"
hasnt "$T" "ctrlpanel's default" "no default limits: every zone gives its own"
J=$($CP temps --json 2>&1); echo "$J" > $O/temps.json
if command -v python3 >/dev/null; then
  L=$(printf '%s' "$J" | python3 -c 'import json,sys; print(" ".join(t["label"] + "=" + t["level"] for t in json.load(sys.stdin) if t["driver"] == "acpitz"))')
  has "$L" "acpitz temp1=good acpitz temp2=warm acpitz temp3=hot" "--json: each sensor's level, for scripts"
  Z=$(printf '%s' "$J" | python3 -c 'import json,sys; print(" ".join(str(t["zone"]) for t in json.load(sys.stdin) if t["driver"] == "acpitz"))')
  has "$Z" "$Z0 $Z1 $Z2" "--json: each reading matched to its zone"
fi

section "Troubleshoot"
R=$($CP troubleshoot 0 2>&1 | plain); echo "$R" > $O/troubleshoot.txt
has "$R" "acpitz temp3 at 90 °C, at or over its hot limit of 85 °C: the firmware's hot trip point" "the hot zone is a finding, with its limit's source"
has "$R" "look next: Dashboard (c: temperatures)" "it points at the Dashboard's temperatures"
hasnt "$R" "acpitz temp2 at" "warm is no finding"
hasnt "$R" "acpitz temp1 at" "good is no finding"
J=$($CP troubleshoot 0 --json 2>&1)
if printf '%s' "$J" | grep -q '"sev": "warn"' && printf '%s' "$J" | grep -q '"resource": "Hardware"'; then ok "--json: a warning, resource Hardware"; else bad "--json: no Hardware warning"; fi

section "the report"
H=$($CP report hardware 2>&1); echo "$H" > $O/report-hardware.md
has "$H" "## Hardware health" "report hardware: its section"
has "$H" "| acpitz temp3 ($Z2) | acpitz | 90.0 °C | **hot** | ~75 °C | 85 °C | 100 °C |" "the hot zone's row: state in bold, each limit"
has "$H" "| acpitz temp2 ($Z1) | acpitz | 78.0 °C | warm |" "the warm zone's row"
has "$H" "### Drives (SMART)" "the drives' part"
S=$($CP report summary 2>&1); echo "$S" > $O/report-summary.md
has "$S" "| Temperatures at or over a hot or critical limit | **acpitz temp3 90 °C (hot at 85)** |" "the summary names the hot sensor"

echo
echo "passed $pass, failed $fail"
[ $fail -eq 0 ]
