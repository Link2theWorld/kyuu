# Laptop of an administrator with the programs of the cloud providers and code hosts.
FROM google/cloud-sdk:596.0.2-alpine AS gcloud
FROM hetznercloud/cli:v1.72.1 AS hcloud
FROM --platform=linux/amd64 digitalocean/doctl:2.20.0 AS doctl
FROM --platform=linux/amd64 vultr/vultr-cli:v3.12.0 AS vultr
FROM gitlab/glab:v1.141.0 AS glab
FROM debian:13
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      awscli gh jq curl python3 procps ca-certificates
COPY --from=gcloud /google-cloud-sdk /opt/google-cloud-sdk
COPY --from=hcloud /ko-app/hcloud /usr/local/bin/hcloud
COPY --from=doctl /app/doctl /usr/local/bin/doctl
COPY --from=vultr /vultr-cli /usr/local/bin/vultr-cli
COPY --from=glab /usr/bin/glab /usr/local/bin/glab
RUN ln -s /opt/google-cloud-sdk/bin/gcloud /usr/local/bin/gcloud
CMD ["sleep", "infinity"]
