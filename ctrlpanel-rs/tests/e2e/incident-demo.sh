#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# A made-up incident for the screenshots of Investigate (capture.py --only investigate), in a disposable
# container: an account, a job, a script that only prints, a setuid copy of getent and a shell history.
# Nothing in it attacks, listens or connects; the address is the documentation's (RFC 5737).
set -e
grp=sudo; getent group sudo >/dev/null || grp=wheel
useradd -m -s /bin/bash svc-backup; usermod -aG $grp svc-backup
mkdir -p -m 700 /root/.ssh
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtoPc3KLUyV5uFre+GfimIZkgQbX22KmBUHmGRywx5Y demo@elsewhere" >> /root/.ssh/authorized_keys
printf '#!/bin/sh\n# inert: only prints\necho would fetch http://203.0.113.9:8080/stage2\n' > /tmp/.kworker.sh
chmod 755 /tmp/.kworker.sh; touch -d '2024-01-01 00:00:00' /tmp/.kworker.sh
mkdir -p /etc/cron.d; echo '*/5 * * * * root /tmp/.kworker.sh >/dev/null 2>&1' > /etc/cron.d/apt-compat2
cp /usr/bin/getent /usr/local/bin/helper; chmod 4755 /usr/local/bin/helper
# the commands are typed after the account was made, not before
sleep 95
now=$(date +%s)
printf '#%s\nid\n#%s\nfind / -perm -4000 -type f 2>/dev/null\n#%s\ncat /etc/shadow\n#%s\nhistory -c\n' $((now - 90)) $((now - 80)) $((now - 60)) $((now - 5)) > /home/svc-backup/.bash_history
chown svc-backup /home/svc-backup/.bash_history
logger -t sudo '  svc-backup : TTY=pts/3 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash /tmp/.kworker.sh' 2>/dev/null || true
