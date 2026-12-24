#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Investigate (`ctrlpanel investigate`) against a made-up incident: inert files, an account, a job and a
# shell history that leave the traces a real one does. Nothing here attacks, listens or connects; the
# addresses are the documentation's (RFC 5737). Each trace has to be found, an ordinary system's
# files must not be, reading must change nothing, and an archive that was tampered with must be told
# from one that wasn't. Run as root in a disposable container or VM with systemd.
#
#   sh e2e-investigate.sh /path/to/ctrlpanel
CP=${1:?usage: e2e-investigate.sh CTRLPANEL}
pass=0; fail=0
X=/var/lib/inv-test; O=$X/out; mkdir -p $X
ok() { pass=$((pass + 1)); echo "ok    $1"; }
bad() { fail=$((fail + 1)); echo "FAIL  $1"; tail -n 8 $O | sed 's/^/      /'; }
t() { what=$1; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }
inv() { "$CP" investigate "$@" > $O 2>$X/err; rc=$?; }
# python over the JSON of the last command: j 'expression over d'
j() { python3 -c 'import json,sys; d=json.load(open("/var/lib/inv-test/out")); sys.exit(not ('"$1"'))' 2>>$X/err; }

echo "== before: an ordinary system"
inv files --json; t "no alert among an ordinary system's files" j 'not [x for x in d if x["level"]=="alert"]'
inv commands --json; t "no alert among its commands" j 'not [x for x in d["commands"] if x["level"]=="alert"]'
sleep 1.1; t0=$(date '+%Y-%m-%d %H:%M:%S'); sleep 1.1

echo "== the made-up incident"
useradd -m -s /bin/bash svcadm 2>/dev/null
mkdir -p /root/.ssh; k0=$(cat /root/.ssh/authorized_keys 2>/dev/null)
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtoPc3KLUyV5uFre+GfimIZkgQbX22KmBUHmGRywx5Y demo@elsewhere" >> /root/.ssh/authorized_keys
printf '#!/bin/sh\n# inert: only prints\necho would fetch http://203.0.113.9:8080/stage2\n' > /tmp/.kworkerd; chmod 755 /tmp/.kworkerd; touch -d '2024-01-01 00:00:00' /tmp/.kworkerd
mkdir -p /etc/cron.d; echo '17 3 * * * root /tmp/.kworkerd' > /etc/cron.d/apt-compat2
# (bash and getent: programs of their own everywhere, where sleep and true can be one with many names)
cp /bin/bash /tmp/upd-inv; (sleep 7200 | setsid /tmp/upd-inv -c 'read -r x') >/dev/null 2>&1 &
sleep 0.5; pid=$(pidof upd-inv); rm -f /tmp/upd-inv
cp /usr/bin/getent /usr/local/bin/helper-inv; chmod 4755 /usr/local/bin/helper-inv
cp /usr/bin/getent /var/tmp/holiday.jpg; chmod 755 /var/tmp/holiday.jpg
now=$(date +%s)
printf '#%s\nls\n#%s\nfind / -perm -4000 -type f 2>/dev/null\n#%s\ncat /etc/shadow\n#%s\nmysql -pS3cretWord db\n#%s\nhistory -c\n' $now $now $now $now $now > /home/svcadm/.bash_history; chown svcadm /home/svcadm/.bash_history
sum=$(sha256sum /usr/local/bin/helper-inv | cut -c1-64)

echo "== the time line"
inv timeline "$t0" --json
t "it is JSON and in order" j 'd["events"] and all(a["at"]<=b["at"] for a,b in zip(d["events"],d["events"][1:]))'
for w in "/tmp/.kworkerd created or replaced" "/etc/cron.d/apt-compat2 created or replaced" "/usr/local/bin/helper-inv created or replaced" "authorized_keys" "cat /etc/shadow"; do
    t "it has: $w" j '[e for e in d["events"] if '"\"$w\""' in e["what"]]'
done
t "it has the new account" j '[e for e in d["events"] if e["source"]=="account" or "svcadm" in e["what"]+e["who"]]'
t "what deserves a look says why, with a technique" j '[e for e in d["events"] if e["level"]!="info" and "T1" in e["why"]]'
inv timeline "$t0" csv; t "CSV has Timesketch's columns" sh -c 'head -1 /var/lib/inv-test/out | grep -q "message" && head -1 /var/lib/inv-test/out | grep -q "datetime" && head -1 /var/lib/inv-test/out | grep -q "timestamp_desc"'
t "and parses" python3 -c 'import csv; r=list(csv.DictReader(open("/var/lib/inv-test/out"))); assert len(r)>5 and all(x["datetime"] and x["message"] for x in r)'
inv bodyfile; t "the body file has mactime's eleven columns" python3 -c 'v=[l.rstrip("\n").split("|") for l in open("/var/lib/inv-test/out",errors="replace")]; assert len(v)>100 and all(len(x)==11 for x in v)'

echo "== the commands"
inv commands --json
t "exit status 2: an alert" test $rc -eq 2
t "the shadow file, the setuid search, the cleared history" j 'all([c for c in d["commands"] if w in c["text"]] for w in ("/etc/shadow","-perm -4000","history -c"))'
t "ls isn't one of them" j 'not [c for c in d["commands"] if c["text"]=="ls"]'
inv commands --all --json; t "all of them, with their times" j '[c for c in d["commands"] if c["text"]=="ls" and c["at"]>0]'
t "a password on a command line is left out" sh -c '! grep -q S3cretWord /var/lib/inv-test/out'

echo "== the files"
inv files --json
t "the setuid program of no package is an alert" j '[x for x in d if x["path"]=="/usr/local/bin/helper-inv" and x["level"]=="alert"]'
t "the hidden program in /tmp" j '[x for x in d if x["path"]=="/tmp/.kworkerd"]'
t "the running program whose file is gone" j '[x for x in d if x["path"]=="/proc/'"$pid"'/exe"]'
a0=$(stat -c %X /tmp/.kworkerd); sleep 1.1
inv file /tmp/.kworkerd --json; t "the job that starts it, an alert" j 'd["started_by"] and [n for n in d["notes"] if n["level"]=="alert" and "apt-compat2" in n["what"]]'
t "its date was set back" j '[n for n in d["notes"] if "T1070.006" in n["why"]+n["what"]]'
t "the address inside" j '[x for x in d["inside"] if "203.0.113.9" in str(x)]'
t "its checksum is sha256sum's" j 'd["sums"]["sha256"]=="'"$(sha256sum /tmp/.kworkerd | cut -c1-64)"'" and d["sums"]["md5"]=="'"$(md5sum /tmp/.kworkerd | cut -c1-32)"'" and d["sums"]["sha1"]=="'"$(sha1sum /tmp/.kworkerd | cut -c1-40)"'"'
touch -a -d '2024-02-02 00:00:00' /tmp/.kworkerd; a0=$(stat -c %X /tmp/.kworkerd); inv file /tmp/.kworkerd; t "looking at it leaves its access time" test "$(stat -c %X /tmp/.kworkerd)" = "$a0"
inv file /var/tmp/holiday.jpg --json; t "a program called .jpg" j '[n for n in d["notes"] if n["level"]=="alert" and "T1036" in n["why"]]'
inv file /proc/$pid/exe --json; t "a deleted program is still examined" j 'd["sums"]["sha256"]=="'"$(sha256sum /proc/$pid/exe | cut -c1-64)"'"'
inv file "$(command -v ls)" --json; t "nothing stands out about ls, and its package is named" j 'not [n for n in d["notes"] if n["level"]!="info"] and "none" not in d["package"]'

echo "== the indicators"
inv sweep "$sum" 'hxxp://203.0.113[.]9:8080/stage2' 198.51.100.77 --json
t "the checksum is found by reading the programs" j '[m for m in d["matches"] if m["indicator"]["value"]=="'"$sum"'" and "helper-inv" in m["place"]+m["what"]]'
t "the address is found inside the script" j '[m for m in d["matches"] if "203.0.113.9" in m["indicator"]["value"] and ".kworkerd" in m["place"]]'
t "the one that isn't here isn't found" j 'not [m for m in d["matches"] if "198.51.100.77" in m["indicator"]["value"] and "sweep" not in m["what"]]'
t "exit status 2" test $rc -eq 2
printf 'nothing on this line\n192.0.2.200\n' | "$CP" investigate sweep - > $O 2>&1; t "nothing found: exit status 0, from standard input" test $? -eq 0

echo "== the evidence"
mkdir -p $X/ev; cat /home/svcadm/.bash_history > $X/hist.before; b=$(date +%s)
inv collect $X/ev case INV-7 by tester why "a test" --json; e=$(($(date +%s) - b))
A=$(python3 -c 'import json; print(json.load(open("/var/lib/inv-test/out"))["archive"])' 2>/dev/null)
t "collected in $e s: $(ls -la "$A" 2>/dev/null | awk '{print $5}') bytes" test -s "$A"
t "for root's eyes only" test "$(stat -c %a "$A")" = 600
t "nothing half done stays" sh -c "! ls $X/ev/*.part"
t "the checksum beside it agrees" sh -c "cd $X/ev && sha256sum -c *.sha256"
tar -tzf "$A" > $X/list 2>$X/err; t "tar reads it" test $? -eq 0
for w in case.txt collection.log manifest.sha256 not-collected.tsv files/etc/passwd files/tmp/.kworkerd files/etc/cron.d/apt-compat2 files/home/svcadm/.bash_history; do t "it holds $w" grep -q "/$w$" $X/list; done
t "and the deleted program" sh -c "grep -q '$pid' $X/list"
t "without the password hashes" sh -c "! grep -q '/etc/shadow$' $X/list && ! grep -q 'ssh_host_.*_key$' $X/list"
rm -rf $X/un; mkdir $X/un; tar -xzf "$A" -C $X/un 2>/dev/null; t "each member has the checksum the manifest says" sh -c "cd $X/un/* && sha256sum -c manifest.sha256"
t "the copy is the file" cmp "$(find $X/un -path '*files/tmp/.kworkerd')" /tmp/.kworkerd
t "the case is in it" sh -c "grep -q INV-7 $X/un/*/case.txt && grep -q tester $X/un/*/case.txt"
inv verify "$A"; t "verify: whole" test $rc -eq 0
# somebody changes one file in it, and makes the checksum beside it fit
f=$(find $X/un -path '*files/tmp/.kworkerd'); echo '# changed' >> "$f"; B=$X/ev/evidence-changed-20260101T000000Z.tar.gz
tar -czf $B -C $X/un . 2>/dev/null && (cd $X/ev && sha256sum "$(basename $B)" > "$(basename $B).sha256")
inv verify $B --json; t "verify: one member was changed, and which" j '[x for x in d["bad"] if ".kworkerd" in str(x)] and True'
t "exit status 2" test $rc -eq 2
head -c 2000 "$A" > $X/ev/cut.tar.gz; inv verify $X/ev/cut.tar.gz; t "verify: half an archive isn't a whole one" test $rc -ne 0
inv list $X/ev; t "both are listed" test "$(grep -c evidence- $O)" -eq 2
inv collect $X/ev case INV-8 files off secrets on --json; A=$(python3 -c 'import json; print(json.load(open("/var/lib/inv-test/out"))["archive"])'); tar -tzf "$A" > $X/list
t "files off: only what a restart would erase" sh -c "! grep -q 'files/etc/passwd' $X/list && grep -q volatile $X/list"
# stopped half way: Ctrl-C takes the half archive along
cat > $X/stop.py <<'PY'
import glob, signal, subprocess, sys, time
p = subprocess.Popen([sys.argv[1], "investigate", "collect", sys.argv[2], "case", "INV-9"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
end = time.time() + 300
while not glob.glob(sys.argv[2] + "/*.part") and time.time() < end:
    time.sleep(0.01)
p.send_signal(getattr(signal, sys.argv[3]))
out = p.communicate(timeout=600)[0].decode(errors="replace")
print(p.returncode, out[-300:])
sys.exit(p.returncode == 0 or bool(glob.glob(sys.argv[2] + "/*.part")))
PY
n=$(ls $X/ev/*.tar.gz | wc -l)
for s in SIGINT SIGTERM; do python3 $X/stop.py "$CP" $X/ev $s > $O 2>&1; r=$?; t "stopped by $s: it ends with an error, and nothing is left" test $r -eq 0 -a "$(ls $X/ev/*.tar.gz | wc -l)" -eq "$n"; done
t "the history wasn't touched" cmp /home/svcadm/.bash_history $X/hist.before

echo "== cleaning up"
kill "$pid" 2>/dev/null; userdel -r svcadm 2>/dev/null; rm -rf /tmp/.kworkerd /etc/cron.d/apt-compat2 /usr/local/bin/helper-inv /var/tmp/holiday.jpg $X/un $X/ev
if [ -n "$k0" ]; then printf '%s\n' "$k0" > /root/.ssh/authorized_keys; else rm -f /root/.ssh/authorized_keys; fi
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
