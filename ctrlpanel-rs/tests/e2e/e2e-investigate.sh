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
inv files --json; t "no alert among an ordinary system's files" j 'not [x for x in d["files"] if x["level"]=="alert"]'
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
t "the setuid program of no package is an alert" j '[x for x in d["files"] if x["path"]=="/usr/local/bin/helper-inv" and x["level"]=="alert"]'
t "the hidden program in /tmp" j '[x for x in d["files"] if x["path"]=="/tmp/.kworkerd"]'
t "the running program whose file is gone" j '[x for x in d["files"] if x["path"]=="/proc/'"$pid"'/exe"]'
a0=$(stat -c %X /tmp/.kworkerd); sleep 1.1
inv file /tmp/.kworkerd --json; t "the job that starts it, an alert" j 'd["started_by"] and [n for n in d["notes"] if n["level"]=="alert" and "apt-compat2" in n["what"]]'
t "its date was set back" j '[n for n in d["notes"] if "T1070.006" in n["why"]+n["what"]]'
t "the address inside" j '[x for x in d["inside"] if "203.0.113.9" in str(x)]'
t "its checksum is sha256sum's" j 'd["sums"]["sha256"]=="'"$(sha256sum /tmp/.kworkerd | cut -c1-64)"'" and d["sums"]["md5"]=="'"$(md5sum /tmp/.kworkerd | cut -c1-32)"'" and d["sums"]["sha1"]=="'"$(sha1sum /tmp/.kworkerd | cut -c1-40)"'"'
touch -a -d '2024-02-02 00:00:00' /tmp/.kworkerd; a0=$(stat -c %X /tmp/.kworkerd); inv file /tmp/.kworkerd; t "looking at it leaves its access time" test "$(stat -c %X /tmp/.kworkerd)" = "$a0"
inv file /var/tmp/holiday.jpg --json; t "a program called .jpg" j '[n for n in d["notes"] if n["level"]=="alert" and "T1036" in n["why"]]'
inv file /proc/$pid/exe --json; t "a deleted program is still examined" j 'd["sums"]["sha256"]=="'"$(sha256sum /proc/$pid/exe | cut -c1-64)"'"'
inv file "$(command -v ls)" --json; t "nothing stands out about ls, and its package is named" j 'not [n for n in d["notes"] if n["level"]!="info"] and "none" not in d["package"]'
# names that aren't text have a row each, and are examined as they are printed; as they are, they are refused
for n in 377 376; do cp /usr/bin/getent "/var/tmp/$(printf 'inv\'$n)"; done; chmod 755 /var/tmp/inv*
inv files --json; t "two names that aren't text are two files" j 'all([x for x in d["files"] if x["path"]=="/var/tmp/inv"+c] for c in ("\\xff","\\xfe"))'
inv file '/var/tmp/inv\xff' --json; t "each is examined by the name in the list" j 'd["path"]=="/var/tmp/inv\\xff" and d["size"]>1000'
"$CP" investigate file "/var/tmp/$(printf 'inv\377')" > $O 2>&1; t "typed as it is, it is refused in a sentence" sh -c "test $? -eq 1 && grep -q 'xff' $O && ! grep -q panicked $O"
# a name that reads another way than it is, by the way the list writes it; and a directory that a group shares
cp /usr/bin/getent "/var/tmp/$(printf 'inv\342\200\256gpj.sh')"
inv file '/var/tmp/inv\xe2\x80\xaegpj.sh' --json; t "a name made to deceive is said to be one" j 'd["size"]>1000 and [n for n in d["notes"] if "T1036.006" in n["why"]]'
mkdir -p /srv; chmod g+s /srv; inv file /srv --json; t "a directory that hands its group on is no alert" j 'not [n for n in d["notes"] if n["level"]=="alert"]'; chmod g-s /srv
# one account's files don't crowd out the others
su svcadm -s /bin/sh -c 'mkdir /tmp/inv-many && cd /tmp/inv-many && i=0; while [ $i -lt 230 ]; do : > f$i; i=$((i + 1)); done; chmod 755 f*'
inv files --json; t "230 files of one account: 200 rows, and the others are still there" j 'len([x for x in d["files"] if "/inv-many/" in x["path"]])<=200 and [x for x in d["files"] if x["path"]=="/tmp/.kworkerd"] and "svcadm" in str(d["left_out"])'
rm -rf /tmp/inv-many
if command -v dpkg-divert >/dev/null; then
    dpkg-divert --local --rename --add /usr/bin/tac >/dev/null 2>&1; cp /usr/bin/getent /usr/bin/tac
    inv files --json; t "a program in place of a diverted one, and not the package's own" j '[x for x in d["files"] if x["path"]=="/usr/bin/tac"] and not [x for x in d["files"] if x["path"]=="/usr/bin/tac.distrib"]'
    inv sweep path /usr/bin/tac /usr/bin/tac.distrib --json; t "the sweep says the same" j '[m["level"] for m in d["matches"] if m["place"]=="/usr/bin/tac"]==["alert"] and [m["level"] for m in d["matches"] if m["place"]=="/usr/bin/tac.distrib"]==["review"]'
    rm /usr/bin/tac; dpkg-divert --local --rename --remove /usr/bin/tac >/dev/null 2>&1
fi
# another program at a package's name, in a namespace of its own: the report doesn't call it the package's
cp /bin/bash /var/tmp/inv-imp; (sleep 7200 | setsid unshare -m sh -c 'mount --bind /var/tmp/inv-imp /usr/bin/paste && exec /usr/bin/paste -c "read -r x"') >/dev/null 2>&1 &
sleep 1; p2=$(pgrep -f '^/usr/bin/paste -c' | head -1)
if [ -n "$p2" ]; then
    "$CP" report process "$p2" > $O 2>&1; t "a program mounted over another: no package, and no match" sh -c "grep -q 'none: it runs from another file system' $O && ! grep -q 'matches the package' $O"
    kill "$p2"
fi

echo "== the indicators"
inv sweep "$sum" 'hxxp://203.0.113[.]9:8080/stage2' 198.51.100.77 --json
t "the checksum is found by reading the programs" j '[m for m in d["matches"] if m["indicator"]["value"]=="'"$sum"'" and "helper-inv" in m["place"]+m["what"]]'
t "the address is found inside the script" j '[m for m in d["matches"] if "203.0.113.9" in m["indicator"]["value"] and ".kworkerd" in m["place"]]'
t "the one that isn't here isn't found" j 'not [m for m in d["matches"] if "198.51.100.77" in m["indicator"]["value"] and "sweep" not in m["what"]]'
t "exit status 2" test $rc -eq 2
printf 'nothing on this line\n192.0.2.200\n' | "$CP" investigate sweep - > $O 2>&1; t "nothing found: exit status 0, from standard input" test $? -eq 0
# places that hold libraries, a zero byte, a link to another disk, a name that a package has, and a long list
mkdir -p /usr/lib/inv-mod /usr/share/inv-mod; printf 'inert' > /usr/lib/inv-mod/evilx.ko; cp /usr/lib/inv-mod/evilx.ko /usr/share/inv-mod/evilx.ko
isum=$(sha256sum /usr/lib/inv-mod/evilx.ko | cut -c1-64); inv sweep "$isum" evilx.ko --json
t "a library directory is searched, by checksum and by name" j 'len([m for m in d["matches"] if m["place"] in ("/usr/lib/inv-mod/evilx.ko","/usr/share/inv-mod/evilx.ko")])==4'
t "and the places are named" j '"/usr/lib," in str(d["looked"]) and "/var/lib" in str(d["looked"])'
mkdir -p /inv-disk; printf '<?php // t.inv-host.net\n' > /inv-disk/i.php; ln -s /inv-disk /srv/inv; printf '# \0\n* * * * * root true s.inv-host.net\n' > /etc/cron.d/inv-zero
inv sweep 't.inv-host.net' 's.inv-host.net' --json; t "behind a link, and in a file with a zero byte" j '[m for m in d["matches"] if m["place"]=="/inv-disk/i.php:1"] and [m for m in d["matches"] if m["place"].startswith("/etc/cron.d/inv-zero")]'
# a directory of programs behind a link has its text searched whatever else is in the list
mkdir -p /usr/lib/inv-cgi; printf '#!/bin/sh\n# u.inv-host.net\n' > /usr/lib/inv-cgi/t.cgi; ln -s /usr/lib/inv-cgi /srv/inv-cgi
inv sweep u.inv-host.net loader-inv.elf "$isum" --json; t "a linked directory of programs, with a name and a checksum in the list" j '[m for m in d["matches"] if m["place"]=="/usr/lib/inv-cgi/t.cgi:2"]'
# a report's sentences on a machine that has such files of its own
printf '0 3 * * * root /usr/local/bin/backup.sh >> /var/log/inv-access.log # inv.run host.name\n' > /etc/cron.d/inv-prose
printf 'Overview\nIt was saved as ~/bin/backup.sh and cleans "inv-access.log"; it calls "inv.run".\n{"host.name": "web01"}\nC2: 192.0.2.201\n' | "$CP" investigate sweep - --json > $O 2>$X/err
t "words in quotes, a key of JSON and a path in a home give no alert" j 'not d["matches"] and len(d["indicators"])==2 and "inv-access.log" in str(d["not_looked_for"])'
# links that take long to follow, as anybody can make them
su svcadm -s /bin/sh -c 'mkdir /tmp/inv-links && cd /tmp/inv-links && python3 -c "
import os
pad = \"../inv-links/\" * 300
for i in range(2535): os.symlink(\"/inv-none\" if i == 0 else pad + \"l%d\" % min(i - 1, 34), \"l%d\" % i)"'
b=$(date +%s); inv sweep 192.0.2.201 --json; e=$(($(date +%s) - b)); t "2,535 slow links: $e s, and what wasn't followed is named" j "$e<60 and '/tmp: ' in str(d['left_out']) and 'past the 2000 followed there' in str(d['left_out'])"
inv sweep path /usr/bin/getent /etc/passwd --json; t "a package's file is a find to review, with the package's name: exit status 0 or 3" j 'any(m["level"]=="review" and "the package" in m["what"] for m in d["matches"]) and not any(m["level"]=="alert" for m in d["matches"]) and "/etc/passwd" in str(d["not_looked_for"])'
t "without an alert" sh -c "test $rc -eq 0 -o $rc -eq 3"
python3 -c 'import hashlib; print("\n".join(hashlib.sha256(b"%d" % i).hexdigest() for i in range(66000)))' > $X/list; echo "$isum" >> $X/list
"$CP" investigate sweep - < $X/list > $O 2>&1; t "a list of 4 MB through a pipe is read to its end" test $? -eq 2
rm -rf /usr/lib/inv-mod /usr/share/inv-mod /srv/inv /inv-disk /etc/cron.d/inv-zero /usr/lib/inv-cgi /srv/inv-cgi /etc/cron.d/inv-prose /tmp/inv-links

echo "== the evidence"
mkdir -p $X/ev; cat /home/svcadm/.bash_history > $X/hist.before
# what somebody with an account can put in the way: links in place of directories, names that are no text, names
# of two lines, a deep directory, names like a key's; and what mustn't go into an archive that others get
useradd -m -s /bin/bash invlink 2>/dev/null; rm -rf /home/invlink/.ssh /home/invlink/.config; ln -s /etc /home/invlink/.ssh; ln -s /var/lib /home/invlink/.config
L=$(printf 'inv\nline'); N=$(printf 'inv\351name'); Z=0000000000000000000000000000000000000000000000000000000000000000
mkdir -p "/tmp/inv1/2/3/4/5/6/7" "/tmp/$(printf 'inv\n%s  findings' $Z)"
for f in "/tmp/$L" "/tmp/$N" /tmp/inv1/2/3/4/5/6/7/implant /tmp/inv-loot.key "/tmp/$(printf 'inv\n%s  findings' $Z)/timeline-30-days.csv"; do echo inert > "$f"; done
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nnot a key\n-----END OPENSSH PRIVATE KEY-----\n' > /root/.ssh/inv-deploy; echo 'db:5432:*:al:S3cretPass' > /home/svcadm/.pgpass
cp /bin/bash /usr/local/bin/held-inv; (sleep 7200 | setsid /usr/local/bin/held-inv -c 'read -r x' held --password=S3cretArg --token 'S3cretArg two' --port 1) >/dev/null 2>&1 &
sleep 0.5; held=$(pidof held-inv)
# a unit that is described by its command, a password file of the panel's own, and what came in through a service
systemd-run -q --unit inv-run /bin/sh -c 'sleep 7200 # --password=S3cretArg --host=x' 2>/dev/null
mkdir -p /etc/ctrlpanel/cifs /var/lib/inv-svc/.ssh; printf 'username=al\npassword=S3cretPass\n' > /etc/ctrlpanel/cifs/inv-share
useradd -r -d /var/lib/inv-svc -s /usr/sbin/nologin invsvc 2>/dev/null; echo id > /var/lib/inv-svc/.bash_history; echo x > /var/lib/inv-svc/.ssh/authorized_keys
printf '#!/bin/sh\n# PRIVATE KEY-----\n' > /tmp/inv-mention.sh
touch -a -d '2024-02-02 00:00:00' /home/svcadm/.bash_history /usr/local/bin/held-inv
old=$(date -d '2024-02-02 00:00:00' +%s); b=$(date +%s)
inv collect $X/ev case INV-7 by tester why "a test" --json; e=$(($(date +%s) - b)); at="$(stat -c %X /home/svcadm/.bash_history) $(stat -c %X /usr/local/bin/held-inv)"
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
t "the names that are no text, and those of two lines" sh -c "cd $X/un/*/files/tmp && test -f '$L' && test -f '$N'"
t "the deep directory, and what is only named like a key" sh -c "grep -q /tmp/inv1/2/3/4/5/6/7/implant $X/list && grep -q /tmp/inv-loot.key $X/list"
t "no link leads out of a home" sh -c "! grep -q files/home/invlink/.ssh/ $X/list && ! grep -q files/home/invlink/.config/ $X/list && grep -q '^/home/invlink/.ssh.*/etc' $X/un/*/files/symbolic-links.tsv && grep -q '^/home/invlink/.config' $X/un/*/files/symbolic-links.tsv"
t "no private key and no password file, and each is listed" sh -c "! grep -Eq 'inv-deploy|[.]pgpass|/etc/security/opasswd' $X/list && grep -q '^/root/.ssh/inv-deploy.*private key' $X/un/*/not-collected.tsv && grep -q '^/home/svcadm/.pgpass.*secrets on' $X/un/*/not-collected.tsv"
t "nor the panel's own password file" sh -c "! grep -q cifs/inv-share $X/list && grep -q '^/etc/ctrlpanel/cifs/inv-share.*secrets on' $X/un/*/not-collected.tsv"
t "a script that only mentions a key is there, and a service's history and keys" sh -c "grep -q /tmp/inv-mention.sh $X/list && grep -q /inv-svc/.bash_history $X/list && grep -q /inv-svc/.ssh/authorized_keys $X/list"
t "no password from a command line, and what stands behind it" sh -c "! grep -rq S3cretArg $X/un/*/volatile $X/un/*/findings && grep -q -- '--password=(left out) --token (left out) --port 1' $X/un/*/volatile/processes/processes.tsv"
t "the running program of no package, whole" sh -c "cmp $X/un/*/volatile/programs/$held-held-inv /usr/local/bin/held-inv && grep -q 'held-inv.*copied whole' $X/un/*/volatile/programs/programs.tsv"
t "and of a package's program, that it isn't copied" grep -q 'not copied: a file of the package' $X/un/*/volatile/programs/programs.tsv
t "the access times are what they were, also in the body file" sh -c "test '$at' = '$old $old' && grep -q '|/home/svcadm/.bash_history|.*|$old|' $X/un/*/findings/bodyfile.txt"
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
inv collect /tmp case INV-10 --json; A=$(python3 -c 'import json; print(json.load(open("/var/lib/inv-test/out"))["archive"])'); tar -tzf "$A" > $X/list; inv verify "$A"
t "into /tmp: what is in /tmp is in it, and it is whole" sh -c "test $rc -eq 0 && grep -q 'files/tmp/.kworkerd' $X/list && ! grep -q 'files/tmp/evidence-' $X/list"; rm -f /tmp/evidence-*
# a small disk: what doesn't fit stays out, and is listed; the room that has to stay free does
mkdir -p $X/small
if mount -t tmpfs -o size=640m none $X/small 2>/dev/null; then
    for i in 1 2 3; do head -c 60000000 /dev/urandom > /var/log/inv-big$i; done
    inv collect $X/small case INV-11 --json; A=$(python3 -c 'import json; print(json.load(open("/var/lib/inv-test/out"))["archive"])' 2>/dev/null)
    t "a small disk: what doesn't fit is listed" j '[m for m in d["missed"] if m[0].startswith("/var/log/inv-big") and "free" in m[1]]'
    inv verify "$A"; t "the archive on it is whole" test $rc -eq 0
    t "and the room that has to stay is free" test "$(df --output=avail -m $X/small | tail -1)" -ge 500
    umount $X/small; rm -f /var/log/inv-big?
fi
# stopped half way: Ctrl-C takes the half archive along
truncate -s 500M /tmp/inv-hole
cat > $X/stop.py <<'PY'
import glob, signal, subprocess, sys, time
p = subprocess.Popen([sys.argv[1], "investigate", "collect", sys.argv[2], "case", "INV-9"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
end = time.time() + 300
while not glob.glob(sys.argv[2] + "/*.part") and time.time() < end:
    time.sleep(0.01)
# at once, or in the middle of the large file in /tmp
while sys.argv[4] == "files" and b"temporary files" not in p.stdout.readline():
    pass
time.sleep(0.5 if sys.argv[4] == "files" else 0)
t = time.time()
p.send_signal(getattr(signal, sys.argv[3]))
out = p.communicate(timeout=600)[0].decode(errors="replace")
took = time.time() - t
print(p.returncode, "%.1f s" % took, out[-300:])
sys.exit(p.returncode == 0 or bool(glob.glob(sys.argv[2] + "/*.part")) or took > 10)
PY
n=$(ls $X/ev/*.tar.gz | wc -l)
for s in "SIGINT start" "SIGTERM start" "SIGINT files" "SIGTERM files"; do python3 $X/stop.py "$CP" $X/ev $s > $O 2>&1; r=$?; t "stopped by $s: it ends soon, with an error, and nothing is left" test $r -eq 0 -a "$(ls $X/ev/*.tar.gz | wc -l)" -eq "$n"; done
t "the history wasn't touched" cmp /home/svcadm/.bash_history $X/hist.before

echo "== cleaning up"
kill "$pid" "$held" 2>/dev/null; systemctl stop inv-run 2>/dev/null; userdel -r svcadm 2>/dev/null; userdel -r invlink 2>/dev/null; userdel invsvc 2>/dev/null; rm -rf /var/lib/inv-svc /etc/ctrlpanel/cifs/inv-share /tmp/inv* /var/tmp/inv* /root/.ssh/inv-deploy /usr/local/bin/held-inv /tmp/.kworkerd /etc/cron.d/apt-compat2 /usr/local/bin/helper-inv /var/tmp/holiday.jpg $X/un $X/ev
if [ -n "$k0" ]; then printf '%s\n' "$k0" > /root/.ssh/authorized_keys; else rm -f /root/.ssh/authorized_keys; fi
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
