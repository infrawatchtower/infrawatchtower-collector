# InfraWatchtower Collector

[![Release](https://img.shields.io/badge/Download-latest-green)](https://github.com/infrawatchtower/infrawatchtower-server/pkgs/container/infrawatchtower-server/)
[![License](https://img.shields.io/badge/Licence-MIT-yellow)](LICENSE)

The collector uploads schema-version-1 JSON snapshots over SFTP for ingestion by InfraWatch. Run it on the Linux host whose CPU, memory, network counters, and disks you want to monitor.

## Docker Compose configuration

```yaml
services:
  infrawatchtower-collector:
    image: ghcr.io/infrawatchtower/infrawatchtower-collector:latest
    pull_policy: always
    container_name: infrawatchtower-collector
    init: true
    restart: unless-stopped
    user: root
    network_mode: host
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=16m
    volumes:
      - type: bind
        source: /
        target: /host
        read_only: true
        bind:
          propagation: rslave      
      - type: bind
        source: /host/var/lib/crowdsec/data/
        target: /host/var/lib/crowdsec/data/
        read_only: false
        bind:
          propagation: rslave
      - type: bind
        source: /proc
        target: /host-proc
        read_only: true
      - type: bind
        source: /var/run/docker.sock
        target: /var/run/docker.sock
        read_only: true
        bind:
          propagation: rprivate
    environment:
      SFTP_HOST: "" # SFTP hostname or IP address
      SFTP_PORT: 22
      SFTP_USERNAME: "" # SFTP username
      SFTP_PASSWORD: "" # SFTP password
      SFTP_REMOTE_DIR: /monitor
      HOST_ID: "" # Host ID
      HOST_HOSTNAME: "" # Hostname
      INTERVAL_SECONDS: 3600 # Export interval in seconds (1 hour)
      DOCKER_SOCKET=/var/run/docker.sock
```
By default, the collector reports host metrics only. To include Docker container summaries, set `DOCKER_SOCKET=/var/run/docker.sock` and `DOCKER_GID` to the socket's group ID in `docker/.env`, then run:

```sh
cd docker
docker compose -f compose.yaml -f compose.docker.yaml pull
docker compose -f compose.yaml -f compose.docker.yaml up -d
```

The Docker socket grants broad control of the host's Docker daemon and is effectively root-equivalent. A read-only bind mount does **not** make Docker API operations read-only. Enable this only when necessary and protect the host and compose files.

## CrowdSec metrics

If CrowdSec is installed on the monitored host, the collector detects its `cscli` executable and reads `/host/etc/crowdsec/config.yaml`. The collector needs permission to read that configuration and its local API credentials. It uploads a separate `crowdsec-<HOST_ID>-<timestamp>.json` snapshot with active decisions, alert and bouncer counts, and up to 20 decision summaries. The regular host-metrics file and its filename are unchanged. If CrowdSec is not installed, no CrowdSec file is uploaded. For non-standard installations, set `CSCLI_PATH` and, if needed, `CSCLI_CONFIG` in `.env`.

## Security notes

- The container uses host networking, a read-only host root and `/proc` mount, a read-only container filesystem, and drops Linux capabilities. Host root is still exposed to the collector.
- Configure a dedicated SFTP account limited to the upload directory. The existing upload behavior does not verify the SFTP host key; use only on a trusted network until host-key verification is configured.
- Use a unique `HOST_ID` for each collector. View logs with `docker compose logs -f infrawatchtower-collector`; stop it with `docker compose down`.

## Disclaimer

This software is provided "AS IS", without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and noninfringement.
The authors and copyright holders shall not be held liable for any claim, damages, or other liability arising from the use of, inability to use, modification, or distribution of this software.
This software is provided for general use. Users are solely responsible for ensuring that their use of the software complies with all applicable laws, regulations, and third-party terms of service.
The authors make no guarantees regarding the accuracy, reliability, security, availability, or suitability of the software for any particular purpose.
By using this software, you acknowledge and agree that you do so entirely at your own risk.