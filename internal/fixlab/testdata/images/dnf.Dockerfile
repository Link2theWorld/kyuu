# Red Hat family target for the fix lab: real systemd, sshd, firewalld, databases, nginx, Podman and Docker.
# Every service is installed but disabled. A case enables what it needs.
ARG BASE=rockylinux/rockylinux:9
FROM ${BASE}
RUN dnf -y -q install --setopt=install_weak_deps=False \
      systemd openssh-server openssh-clients sudo firewalld iproute nftables procps-ng passwd shadow-utils util-linux \
      hostname openssl python3 cronie dnf-plugins-core policycoreutils findutils
RUN dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo \
 && dnf -y -q install --setopt=install_weak_deps=False docker-ce docker-ce-cli containerd.io docker-compose-plugin
# Red Hat 10 ships Valkey in place of Redis.
RUN (dnf -y -q install --setopt=install_weak_deps=False redis || dnf -y -q install --setopt=install_weak_deps=False valkey) \
 && dnf -y -q install --setopt=install_weak_deps=False postgresql-server mariadb-server nginx podman
RUN systemctl disable docker.service docker.socket containerd.service redis.service valkey.service postgresql.service mariadb.service nginx.service firewalld.service nftables.service podman.socket 2>/dev/null; \
    systemctl mask getty.target console-getty.service systemd-logind.service systemd-udevd.service systemd-resolved.service dnf-makecache.timer 2>/dev/null; \
    : > /etc/machine-id; ssh-keygen -A; test -x /sbin/init && test -x /usr/bin/docker && test -x /usr/sbin/sshd
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
