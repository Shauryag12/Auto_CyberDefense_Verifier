# lab-base:1 is a plain Ubuntu 24.04 (noble) root filesystem made with
# debootstrap (see lab/image/build.sh), because Docker Hub is not reachable
# from the machine that ran the lab.
FROM lab-base:1
# fail2ban 1.0 on Python 3.12 needs asynchat, which 3.12 removed; use the
# 3.11 standard-library file, minus its deprecation call
COPY asynchat.py /usr/lib/python3/dist-packages/asynchat.py
RUN mkdir -p /run/sshd /run/fail2ban \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && sed -i 's/^module(load="imklog")/#&/' /etc/rsyslog.conf \
 && ssh-keygen -A
