#!/bin/bash
# Builds the lab image lab-base:2: a plain Ubuntu 24.04 (noble) root filesystem
# made with debootstrap (Docker Hub was not reachable from the lab machine),
# plus the small changes in the Dockerfile. Needs root, debootstrap, Docker,
# and Python 3.11's asynchat.py (fail2ban 1.0 needs it; Python 3.12 removed it).
set -e
R=${ROOTFS:-/tmp/lab-rootfs}
rm -rf "$R"
debootstrap --variant=minbase --components=main,universe --include=openssh-server,openssh-client,python3,iproute2,iptables,fail2ban,python3-pyasyncore,curl,netcat-openbsd,procps,sudo,rsyslog,sshpass,hydra,ca-certificates noble "$R" https://archive.ubuntu.com/ubuntu
tar -C "$R" -c . | docker import - lab-base:1
cd "$(dirname "$0")"
grep -v "^_deprecated(" "${ASYNCHAT:-/usr/lib/python3.11/asynchat.py}" > asynchat.py
docker build -t lab-base:2 .
