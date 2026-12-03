set -e
R=/home/claude/work/rootfs
rm -rf $R
debootstrap --variant=minbase --components=main,universe --include=openssh-server,openssh-client,python3,iproute2,iptables,fail2ban,python3-pyasyncore,curl,netcat-openbsd,procps,sudo,rsyslog,sshpass,hydra,ca-certificates noble $R https://archive.ubuntu.com/ubuntu
tar -C $R -c . | docker import - lab-base:1
echo DONE
# fail2ban needs asynchat (removed in Python 3.12): take Python 3.11's copy
cd "$(dirname "$0")" && grep -v "^_deprecated(" /usr/lib/python3.11/asynchat.py > asynchat.py
docker build -t lab-base:2 .
