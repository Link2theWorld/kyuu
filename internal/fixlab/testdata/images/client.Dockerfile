# Admin laptop and outsider of the fix lab. Both run outside the target.
FROM debian:12
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      openssh-client netcat-openbsd curl redis-tools postgresql-client mariadb-client openssl ca-certificates jq iproute2 procps wireguard-tools sshpass
CMD ["sleep", "infinity"]
