#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# SSH key pairs (`ctrlpanel sshkey pairs|new|import|export|passphrase|delete|hostkeys`) as root
# in a container with OpenSSH's client. ssh-keygen is the oracle: keys of every format it writes
# (OpenSSH, PEM, PKCS#8; ed25519, RSA, ECDSA; with and without a passphrase) are imported, and the
# fingerprints, public halves and SSHFP records ctrlpanel reports must be the ones ssh-keygen -l,
# -y and -r give. The private key must never reach a preview, the change history or the journal.
# The test passphrases below are typed into ssh-keygen's own prompts (stdin, no terminal), as a
# person would at the terminal; ctrlpanel never takes them.
#   bash e2e-sshkeys.sh [path to ctrlpanel]
set -u
umask 022
CP=${1:-/work/ctrlpanel}
U=keylab
W=$(mktemp -d /root/sshkeys-lab.XXXX)
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { if eval "$1"; then ok "$2"; else bad "$2"; fi; }
. /etc/os-release
echo "$PRETTY_NAME, $(ssh -V 2>&1)"
userdel -r $U >/dev/null 2>&1
useradd -m -s /bin/sh $U || { echo "useradd failed"; exit 1; }
H=$(getent passwd $U | cut -d: -f6)
# host keys for the hostkeys check (Arch's image has none until sshd's first start)
ls /etc/ssh/ssh_host_*_key.pub >/dev/null 2>&1 || ssh-keygen -A >/dev/null 2>&1

# the corpus: one key per format ssh-keygen writes
cd "$W" || exit 1
ssh-keygen -q -t ed25519 -N '' -C 'plain@lab' -f k_ed
ssh-keygen -q -t ed25519 -N 'lab-pass-1' -C 'locked@lab' -f k_ed_enc
ssh-keygen -q -t rsa -b 3072 -m PEM -N '' -C 'pem@lab' -f k_rsa_pem
ssh-keygen -q -t rsa -b 2048 -m PEM -N 'lab-pass-2' -C 'pemenc@lab' -f k_rsa_pem_enc
ssh-keygen -q -t ecdsa -b 256 -m PKCS8 -N '' -C 'p8@lab' -f k_ec_p8
ssh-keygen -q -t ecdsa -b 384 -N '' -C 'p384@lab' -f k_ec384
ssh-keygen -q -t rsa -b 1024 -N '' -C 'short@lab' -f k_rsa1024 2>/dev/null
# OpenSSH 10.6's post-quantum hybrid, where this ssh-keygen makes it
ssh -Q key | grep -qx ssh-mldsa44-ed25519 && ssh-keygen -q -t mldsa44-ed25519 -N '' -C 'pq@lab' -f k_pq
fp() { ssh-keygen -l -E sha256 -f "$1" | awk '{print $2}'; }
json() { "$CP" sshkey pairs $U --json; }
field() { python3 -c "import json,sys; d=[p for p in json.load(open('$W/pairs.json')) if p['name']=='$1']; print(d[0]['$2'] if d else 'MISSING')"; }

echo "import"
for k in k_ed k_ed_enc k_rsa_pem k_ec_p8 k_ec384 k_rsa1024 k_pq; do
    [ -f "$k" ] || continue
    # the encrypted OpenSSH key with its .pub: its comment is only there
    pubfile=; [ $k = k_ed_enc ] && pubfile=k_ed_enc.pub
    "$CP" sshkey import $U $k $pubfile --yes <"$k" >"$W/imp-$k.txt" 2>&1
    check "[ -f $H/.ssh/$k ] && [ -f $H/.ssh/$k.pub ]" "$k: imported with its .pub"
done
check "[ \"\$(stat -c %a:%U $H/.ssh/k_ed)\" = 600:$U ] && [ \"\$(stat -c %a:%U $H/.ssh/k_ed.pub)\" = 644:$U ] && [ \"\$(stat -c %a:%U $H/.ssh)\" = 700:$U ]" "modes 0600, 0644, ~/.ssh 0700, all the account's"
check "cmp -s k_ed $H/.ssh/k_ed" "the private key written byte for byte"
check "[ \"\$(cut -d' ' -f1,2 $H/.ssh/k_ed.pub)\" = \"\$(cut -d' ' -f1,2 k_ed.pub)\" ]" "the .pub of an OpenSSH key read from the key itself"
check "[ \"\$(cut -d' ' -f1,2 $H/.ssh/k_rsa_pem.pub)\" = \"\$(cut -d' ' -f1,2 k_rsa_pem.pub)\" ]" "the .pub of a PEM key worked out with ssh-keygen -y"
check "[ \"\$(cut -d' ' -f1,2 $H/.ssh/k_ec_p8.pub)\" = \"\$(cut -d' ' -f1,2 k_ec_p8.pub)\" ]" "the .pub of a PKCS#8 key"
BODY=$(sed -n 3p k_rsa_pem)
check "! grep -rqF -- \"$BODY\" /var/lib/ctrlpanel" "the change history holds no line of an imported key"
check "! grep -qF -- \"$BODY\" $W/imp-k_rsa_pem.txt && grep -q 'a private key, .* not shown' $W/imp-k_rsa_pem.txt" "the preview names the private key without showing it"
check "! journalctl -q --no-pager -t ctrlpanel 2>/dev/null | grep -qF -- \"$BODY\"" "nor does the journal"

echo "refusals"
"$CP" sshkey import $U enc --yes <k_rsa_pem_enc >"$W/r.txt" 2>&1
check "grep -q 'paste the public key' $W/r.txt && [ ! -e $H/.ssh/enc ]" "an encrypted PEM key without its .pub: refused, with why"
"$CP" sshkey import $U enc k_rsa_pem_enc.pub --yes <k_rsa_pem_enc >"$W/r.txt" 2>&1
check "[ \"\$(cut -d' ' -f1,2 $H/.ssh/enc.pub)\" = \"\$(cut -d' ' -f1,2 k_rsa_pem_enc.pub)\" ]" "  and with PUBFILE: imported"
"$CP" sshkey import $U pubonly --yes <k_ed.pub >"$W/r.txt" 2>&1
check "grep -q 'that is a public key' $W/r.txt" "a public key pasted as the private one: refused"
printf 'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n' | "$CP" sshkey import $U putty --yes >"$W/r.txt" 2>&1
check "grep -q puttygen $W/r.txt" "a PuTTY key: refused with the puttygen command"
head -c 300 k_ed | "$CP" sshkey import $U cut --yes >"$W/r.txt" 2>&1
check "grep -q 'cut short' $W/r.txt && [ ! -e $H/.ssh/cut ]" "a key cut short: refused"
"$CP" sshkey import $U k_ed --yes <k_ed >"$W/r.txt" 2>&1
check "grep -q 'exists already' $W/r.txt" "a name that is taken: refused"

echo "pairs (against ssh-keygen -l)"
json >"$W/pairs.json"
for k in k_ed k_ed_enc k_rsa_pem k_ec_p8 k_ec384 enc; do
    src=$k; [ $k = enc ] && src=k_rsa_pem_enc
    check "[ \"\$(field $k fingerprint)\" = \"\$(fp $W/$src.pub)\" ]" "$k: the fingerprint ssh-keygen -l gives"
done
check "[ \"\$(field k_ed passphrase)\" = False ] && [ \"\$(field k_ed_enc passphrase)\" = True ] && [ \"\$(field enc passphrase)\" = True ]" "passphrase or not, for OpenSSH and PEM keys"
check "[ \"\$(field k_rsa_pem bits)\" = 3072 ] && [ \"\$(field k_ec384 bits)\" = 384 ] && [ \"\$(field k_ed bits)\" = 256 ]" "key sizes"
check "[ \"\$(field k_ed_enc comment)\" = locked@lab ]" "an encrypted key's comment, from its .pub"
if [ -f k_pq ]; then
    check "[ \"\$(field k_pq fingerprint)\" = \"\$(fp $W/k_pq.pub)\" ] && [ \"\$(field k_pq comment)\" = pq@lab ]" "mldsa44-ed25519: fingerprint and comment"
    "$CP" sshkey add $U "$(cat k_pq.pub)" --yes >/dev/null 2>&1
    check "[ \"\$($CP sshkey $U | grep -c mldsa44)\" = 1 ]" "  its public key accepted in authorized_keys and listed"
fi
[ -f k_rsa1024 ] && check "field k_rsa1024 problems | grep -q 'too short'" "RSA 1024: flagged too short"
chmod 644 $H/.ssh/k_ec384
json >"$W/pairs.json"
check "field k_ec384 problems | grep -q '0644'" "a key others can read: flagged"
"$CP" sshkey fix $U --yes >/dev/null 2>&1
check "[ \"\$(stat -c %a $H/.ssh/k_ec384)\" = 600 ]" "  sshkey fix puts it back to 0600"
rm -f $H/.ssh/k_rsa_pem.pub
json >"$W/pairs.json"
check "[ \"\$(field k_rsa_pem fingerprint)\" = \"\$(fp $W/k_rsa_pem.pub)\" ]" "a PEM key without its .pub: fingerprint still found"

echo "export"
check "[ \"\$($CP sshkey export $U k_ed | cut -d' ' -f1,2)\" = \"\$(cut -d' ' -f1,2 k_ed.pub)\" ]" "export prints the public key"
"$CP" sshkey export $U k_ed /root/k_ed-copy --yes >"$W/x.txt" 2>&1
check "cmp -s k_ed /root/k_ed-copy && [ \"\$(stat -c %a:%U /root/k_ed-copy)\" = 600:root ]" "export PATH: a 0600 copy, root's"
check "grep -q 'no passphrase' $W/x.txt" "  the preview warns that it has no passphrase"
ID=$(grep -o 'rollback [0-9][^ )`]*' "$W/x.txt" | head -1 | cut -d' ' -f2)
"$CP" rollback "$ID" --yes >/dev/null 2>&1
check "[ ! -e /root/k_ed-copy ]" "  a rollback deletes the copy"
"$CP" sshkey export $U k_ed /root/k_ed-copy2 --dry-run >"$W/x.txt" 2>&1
check "[ ! -e /root/k_ed-copy2 ] && ! grep -qF -- \"\$(sed -n 2p k_ed)\" $W/x.txt" "--dry-run: nothing written, nothing shown"

echo "new (ssh-keygen in the terminal, as the account)"
printf 'lab-pass-3\nlab-pass-3\n' | timeout 120 "$CP" sshkey new $U ed25519 made --yes >"$W/n.txt" 2>&1
check "[ \"\$(stat -c %a:%U $H/.ssh/made)\" = 600:$U ] && [ \"\$(stat -c %a:%U $H/.ssh/made.pub)\" = 644:$U ]" "made by ssh-keygen as $U, 0600 and 0644"
check "ssh-keygen -y -P lab-pass-3 -f $H/.ssh/made >/dev/null 2>&1 && ! ssh-keygen -y -P '' -f $H/.ssh/made >/dev/null 2>&1" "protected by the passphrase typed into ssh-keygen"
check "grep -q \"$U@\" $H/.ssh/made.pub" "the comment is $U@host"
printf '\n\n' | timeout 120 "$CP" sshkey new $U rsa --yes >"$W/n.txt" 2>&1
check "[ \"\$(ssh-keygen -l -f $H/.ssh/id_rsa.pub | awk '{print \$1}')\" = 4096 ]" "rsa: 4096 bits, named id_rsa"
check "! grep -q 'lab-pass' $W/n.txt /var/lib/ctrlpanel -r 2>/dev/null" "no passphrase in ctrlpanel's output or history"
"$CP" sshkey new $U ed25519 made --yes >"$W/n.txt" 2>&1
check "grep -q 'exists already' $W/n.txt" "a name that is taken: refused"

echo "passphrase"
printf 'lab-pass-3\nlab-pass-4\nlab-pass-4\n' | timeout 120 "$CP" sshkey passphrase $U made --yes >"$W/p.txt" 2>&1
check "ssh-keygen -y -P lab-pass-4 -f $H/.ssh/made >/dev/null 2>&1" "changed, by ssh-keygen -p as $U"
printf 'lab-pass-5\nlab-pass-5\n' | timeout 120 "$CP" sshkey passphrase $U k_ed --yes >"$W/p.txt" 2>&1
check "ssh-keygen -y -P lab-pass-5 -f $H/.ssh/k_ed >/dev/null 2>&1 && [ \"\$(stat -c %U $H/.ssh/k_ed)\" = $U ]" "set on a key that had none, still the account's"
check "! ls /var/lib/ctrlpanel/changes/*/*.orig 2>/dev/null | xargs -r grep -l 'PRIVATE KEY' | grep -q ." "no backup of a key in the history"

echo "delete"
"$CP" sshkey delete $U k_ec_p8 --yes >"$W/d.txt" 2>&1
check "[ ! -e $H/.ssh/k_ec_p8 ] && [ ! -e $H/.ssh/k_ec_p8.pub ]" "the key and its .pub gone"
check "grep -q 'one-way' $W/d.txt" "  the preview says it is one-way"

echo "hostkeys (against ssh-keygen -l and -r)"
"$CP" sshkey hostkeys --json >"$W/host.json"
HN=$(cat /proc/sys/kernel/hostname)
for f in /etc/ssh/ssh_host_*_key.pub; do
    t=$(awk '{print $1}' "$f")
    want=$(fp "$f")
    got=$(python3 -c "import json; print([p['fingerprint'] for p in json.load(open('$W/host.json')) if p['public_path']=='$f'][0])")
    check "[ \"$got\" = \"$want\" ]" "$(basename "$f"): fingerprint"
    want_fp=$(ssh-keygen -r "$HN" -f "$f" 2>/dev/null | awk '$5 == 2 {print}')
    got_fp=$(python3 -c "import json; print([p['sshfp'] or '' for p in json.load(open('$W/host.json')) if p['public_path']=='$f'][0])")
    [ -n "$want_fp" ] && check "[ \"$got_fp\" = \"$want_fp\" ]" "  its SSHFP record, as ssh-keygen -r writes it ($t)"
done

userdel -r $U >/dev/null 2>&1
rm -rf "${W:?}" /root/k_ed-copy /root/k_ed-copy2
echo "passed $pass, failed $fail"
[ $fail -eq 0 ]
