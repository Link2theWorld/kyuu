# Fedora target for the fix lab: real systemd, sshd, firewalld, databases, nginx, Podman and Docker.
# Every service is installed but disabled. A case enables what it needs.
ARG BASE=fedora:45
FROM ${BASE}
RUN dnf -y -q install --setopt=install_weak_deps=False \
      systemd openssh-server openssh-clients sudo firewalld iproute nftables procps-ng passwd shadow-utils util-linux \
      hostname openssl python3 cronie dnf-plugins-core policycoreutils findutils wireguard-tools which tar gzip e2fsprogs iptables-nft \
      git httpd php-fpm podman valkey memcached postgresql-server mariadb-server nginx
RUN . /etc/os-release && dnf config-manager addrepo --from-repofile=https://download.docker.com/linux/fedora/docker-ce.repo \
 && dnf -y -q install --setopt=install_weak_deps=False docker-ce docker-ce-cli containerd.io docker-compose-plugin
# Real servers have these, their container image does not.
RUN dnf -y -q install --setopt=install_weak_deps=False dbus-broker acl ipset logrotate iputils systemd-pam && systemctl enable dbus-broker.service
# systemctl stops at the first unit it does not know, so the units go one by one.
RUN for u in docker.service docker.socket containerd.service valkey.service memcached.service postgresql.service mariadb.service nginx.service \
      firewalld.service nftables.service podman.socket; do systemctl disable "$u" 2>/dev/null || true; done; \
    for u in getty.target console-getty.service systemd-logind.service systemd-udevd.service systemd-resolved.service systemd-homed.service systemd-userdbd.service \
      systemd-oomd.service dnf-makecache.timer dnf5-makecache.timer; do systemctl mask "$u" 2>/dev/null || true; done; \
    : > /etc/machine-id; ssh-keygen -A; test -x /sbin/init && test -x /usr/bin/docker && test -x /usr/sbin/sshd
# Containers have no kernel. These are empty packages with the names of real ones: the one of the release in /opt/old,
# and the fixed one in /opt/updates.
RUN dnf -y -q install rpm-build && mkdir -p /opt/updates /opt/old/kernel \
 && { printf '%s\n' 'Name: kernel' 'Version: %{ver}' 'Release: %{rel}' 'Summary: Stand-in without files' 'License: GPLv2' \
        'Requires: kernel-core = %{version}-%{release}' 'Requires: kernel-modules = %{version}-%{release}' '%description' 'Stand-in without files.' '%files'; \
      for p in core modules; do printf "%%package $p\nSummary: Stand-in without files\nProvides: installonlypkg(kernel)\n%%description $p\nStand-in without files.\n%%files $p\n"; done; } > /tmp/kernel.spec \
 && kernel() { rpmbuild -bb --quiet --define "ver $2" --define "rel $3" --define "_rpmdir $1" --define '_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm' /tmp/kernel.spec; } \
 && kernel /opt/old/kernel 7.2.11 300.fc45 && kernel /opt/updates 7.3.11 300.fc45 && rm /tmp/kernel.spec && dnf -y -q remove rpm-build
RUN dnf -y -q upgrade
# The same for real programs, as in the release and with every update.
RUN built() { rpm -qa --qf '%{SOURCERPM} %{NAME}\n' | awk -v s="$1" 'sub(/-[^-]*-[^-]* /, " ") && $1 == s { print $2 }'; } \
 && for s in glibc openssh openssl nginx; do \
      dnf -q download --destdir=/opt/updates $(built $s) && dnf -q --repo=fedora download --destdir=/opt/old/$s $(built $s) || exit 1; done \
# Docker of the distribution, for a setup that takes the one of docker.com off.
 && moby="moby-engine moby-filesystem docker-cli containerd runc libpathrs pigz tini-static" \
 && dnf -q download --destdir=/opt/updates $moby && dnf -q --repo=fedora download --destdir=/opt/old/docker $moby \
 && dnf -y -q install libdnf5-plugin-actions createrepo_c && createrepo_c -q /opt/updates \
# The lab has no way out: packages that a fix installs come from the image.
 && dnf -q download --destdir=/opt/repo sudo nano nftables && createrepo_c -q /opt/repo \
 && dnf -y -q remove createrepo_c && rm -f /etc/yum.repos.d/* /usr/share/dnf5/repos.d/* \
 && printf '[lab]\nname=Fix lab\nbaseurl=file:///opt/repo\ngpgcheck=0\n' > /etc/yum.repos.d/lab.repo && dnf -y -q reinstall sudo nftables && dnf clean -q all
# What some servers had before KYUU. A case installs it.
RUN . /etc/os-release && mkdir /opt/fail2ban && for try in 1 2 3 4 5; do \
      dnf -q --repofrompath="release,https://dl.fedoraproject.org/pub/fedora/linux/releases/$VERSION_ID/Everything/$(uname -m)/os/" --repo=release --no-gpgchecks \
        download --resolve --destdir=/opt/fail2ban fail2ban-server && break; sleep 5; done; ls /opt/fail2ban/fail2ban-server-*.rpm && dnf clean -q all
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
