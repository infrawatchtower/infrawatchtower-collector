# InfraWatchtower Collector

The collector uploads schema-version-1 JSON snapshots directly to the InfraWatch server over HTTPS. Run it on the Linux host whose CPU, memory, network counters, and disks you want to monitor.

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
    cap_add:
      - SYS_CHROOT # Read-only query of the host's cached APT update list
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=16m
      - /host/tmp:rw,noexec,nosuid,nodev,size=32m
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
      SERVER_URL: "${SERVER_URL:?Set SERVER_URL to the server HTTPS URL}"
      UPLOAD_TOKEN: "${UPLOAD_TOKEN:?Set the unique token for this host}"
      HOST_ID: "${HOST_ID:?Set a unique host ID}"
      HOST_HOSTNAME: "" # Hostname
      INTERVAL_SECONDS: 3600 # Export interval in seconds (1 hour)
      DOCKER_SOCKET: "/var/run/docker.sock"
```
By default, the collector reports host metrics and, on Debian/Ubuntu hosts, application packages. To include Docker container summaries, set `DOCKER_SOCKET=/var/run/docker.sock` and `DOCKER_GID` to the socket's group ID in `docker/.env`, then run:

```sh
cd docker
docker compose -f compose.yaml -f compose.docker.yaml pull
docker compose -f compose.yaml -f compose.docker.yaml up -d
```

The Docker socket grants broad control of the host's Docker daemon and is effectively root-equivalent. A read-only bind mount does **not** make Docker API operations read-only. Enable this only when necessary and protect the host and compose files.

Set `SERVER_URL` to the server's HTTPS origin (for example `https://monitor.example.com`), not to `/ingest`; the collector adds that route. In the server website's **Settings** page, create an access key for the collector's exact `HOST_ID`. Set `UPLOAD_TOKEN` to the plaintext key shown once by the server, and keep it in a protected, untracked Compose `.env` file or your deployment secret manager. The server stores only a password hash and supports multiple active keys per host for rotation.

## CrowdSec metrics

If CrowdSec is installed on the monitored host, the collector detects its `cscli` executable and reads `/host/etc/crowdsec/config.yaml`. The collector needs permission to read that configuration and its local API credentials. It uploads a separate `crowdsec-<HOST_ID>-<timestamp>.json` snapshot with active decisions, alert and bouncer counts, and up to 20 decision summaries. The regular host-metrics file and its filename are unchanged. If CrowdSec is not installed, no CrowdSec file is uploaded. For non-standard installations, set `CSCLI_PATH` and, if needed, `CSCLI_CONFIG` in `.env`.

## Software inventory

The collector reads installed application packages from the host's dpkg database on Debian/Ubuntu systems. It checks for upgrades using the host's existing APT package metadata; it does not run package upgrades or refresh repository metadata. A dedicated tmpfs at `/host/tmp` gives the host's read-only APT query a writable temporary directory inside its chroot. Update status is reported as available, up to date, or unknown. Systems without a readable dpkg database are reported as unsupported, and unavailable APT metadata is not treated as proof that packages are current. Inventory is capped at 500 matching packages per device.

## Security notes

- The container uses host networking, a read-only host root and `/proc` mount, a read-only container filesystem, and drops Linux capabilities except `SYS_CHROOT`, used for a read-only host APT query. Host root is still exposed to the collector.
- The collector requires an HTTPS `SERVER_URL` and verifies the server certificate using the system trust store. Do not disable certificate verification or send the token over plain HTTP.
- Give each host a distinct `UPLOAD_TOKEN`. Store it in deployment secrets or a protected environment file, not in source control. Rotate by creating a second key for the same host in server Settings, changing the collector configuration, then revoking the old key.
- Upload acceptance depends on the country policy configured in the server's **Settings** page. Configure the public reverse proxy to overwrite and forward the selected country header; do not try to set that header in the collector.
- Use a unique `HOST_ID` for each collector. View logs with `docker compose logs -f infrawatchtower-collector`; stop it with `docker compose down`.

## Disclaimer

This software is provided "AS IS", without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and noninfringement.
The authors and copyright holders shall not be held liable for any claim, damages, or other liability arising from the use of, inability to use, modification, or distribution of this software.
This software is provided for general use. Users are solely responsible for ensuring that their use of the software complies with all applicable laws, regulations, and third-party terms of service.
The authors make no guarantees regarding the accuracy, reliability, security, availability, or suitability of the software for any particular purpose.
By using this software, you acknowledge and agree that you do so entirely at your own risk.
