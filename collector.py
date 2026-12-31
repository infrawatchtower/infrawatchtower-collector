#!/usr/bin/env python3
"""Collect host metrics and upload InfraWatch JSON snapshots over HTTPS."""

import http.client
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import psutil


PSEUDO_FILESYSTEMS = {
    "autofs",
    "cgroup",
    "cgroup2",
    "configfs",
    "debugfs",
    "devpts",
    "devtmpfs",
    "efivarfs",
    "fusectl",
    "hugetlbfs",
    "mqueue",
    "overlay",
    "proc",
    "pstore",
    "rpc_pipefs",
    "securityfs",
    "squashfs",
    "sysfs",
    "tmpfs",
    "tracefs",
}
HOST_ROOT = "/host"
HOST_MOUNTS = "/host-proc/1/mounts"
DOCKER_SOCKET = os.environ.get("DOCKER_SOCKET", "").strip()
MAX_SOFTWARE_PACKAGES = 500
APPLICATION_SECTIONS = {
    "admin",
    "database",
    "editors",
    "httpd",
    "interpreters",
    "java",
    "mail",
    "net",
    "php",
    "python",
    "ruby",
    "web",
    "vcs",
}
APPLICATION_PREFIXES = (
    "apache2",
    "caddy",
    "crowdsec",
    "docker",
    "fail2ban",
    "mariadb",
    "mysql",
    "nginx",
    "nodejs",
    "openssh-server",
    "php",
    "podman",
    "postgresql",
    "python3",
    "redis",
    "ruby",
    "tomcat",
    "traefik",
)


def required_env(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise ValueError(f"Environment variable {name} is required.")
    return value


def safe_host_id(value):
    host_id = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-.")
    if not host_id:
        raise ValueError("HOST_ID must contain at least one valid ASCII character.")
    return host_id[:128]


def configuration():
    server_url = required_env("SERVER_URL").rstrip("/")
    upload_token = required_env("UPLOAD_TOKEN")
    host_id = safe_host_id(required_env("HOST_ID"))
    try:
        interval = int(os.environ.get("INTERVAL_SECONDS", "3600"))
    except ValueError as error:
        raise ValueError("INTERVAL_SECONDS must be an integer.") from error
    if interval < 10:
        raise ValueError("INTERVAL_SECONDS must be at least 10.")
    parsed_url = urlsplit(server_url)
    if (
        parsed_url.scheme != "https"
        or not parsed_url.netloc
        or parsed_url.path not in ("", "/")
        or parsed_url.username is not None
        or parsed_url.password is not None
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ValueError("SERVER_URL must be an HTTPS base URL without credentials, query, or fragment.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", upload_token):
        raise ValueError("UPLOAD_TOKEN must be a high-entropy URL-safe token of at least 32 characters.")
    return {
        "upload_url": server_url + "/ingest",
        "upload_token": upload_token,
        "host_id": host_id,
        "interval": interval,
    }


def host_hostname():
    configured = os.environ.get("HOST_HOSTNAME", "").strip()
    if configured:
        return configured[:255]
    try:
        with open("/host/etc/hostname", encoding="utf-8") as hostname_file:
            hostname = hostname_file.read().strip()
            if hostname:
                return hostname[:255]
    except OSError:
        pass
    return socket.gethostname()[:255]


def decode_mount_field(value):
    return re.sub(
        r"\\([0-7]{3})",
        lambda match: chr(int(match.group(1), 8)),
        value,
    )


def read_dpkg_applications(status_path):
    with open(status_path, encoding="utf-8", errors="replace") as status_file:
        content = status_file.read()

    installed = {}
    for paragraph in re.split(r"\n\s*\n", content):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line[0].isspace() and ":" in line:
                key, value = line.split(":", 1)
                fields[key] = value.strip()
        name = fields.get("Package", "")
        version = fields.get("Version", "")
        section = fields.get("Section", "").split("/")[-1]
        if (
            fields.get("Status") == "install ok installed"
            and name
            and version
            and (section in APPLICATION_SECTIONS or name.startswith(APPLICATION_PREFIXES))
            and not name.endswith(("-dev", "-dbg", "-doc"))
        ):
            installed[name] = version
    return installed


def read_apt_upgrades():
    chroot = shutil.which("chroot")
    apt_path = os.path.join(HOST_ROOT, "usr/bin/apt")
    if not chroot or not os.path.isfile(apt_path):
        return None

    environment = os.environ.copy()
    environment["LC_ALL"] = "C"
    try:
        result = subprocess.run(
            [
                chroot,
                HOST_ROOT,
                "/usr/bin/apt",
                "-o",
                "Dir::Cache::pkgcache=/dev/null",
                "-o",
                "Dir::Cache::srcpkgcache=/dev/null",
                "list",
                "--upgradable",
            ],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
            check=False,
            env=environment,
        )
    except (OSError, subprocess.SubprocessError) as error:
        print(f"Software update check unavailable: {error}", file=sys.stderr)
        return None
    if result.returncode:
        detail = result.stderr.strip()[:300]
        print(f"Software update check unavailable: {detail or 'host apt returned an error.'}", file=sys.stderr)
        return None

    upgrades = {}
    for line in result.stdout.splitlines():
        match = re.match(
            r"^([^/\s]+)(?:/[^ ]+)?\s+([^\s]+)\s+\S+\s+\[upgradable from:\s*([^\]]+)\]$",
            line.strip(),
        )
        if match:
            upgrades[match.group(1).split(":", 1)[0]] = match.group(2)
    return upgrades


def collect_software():
    status_path = os.path.join(HOST_ROOT, "var/lib/dpkg/status")
    if not os.path.isfile(status_path):
        return "unsupported", []

    try:
        installed = read_dpkg_applications(status_path)
    except OSError as error:
        print(f"Software inventory unavailable: {error}", file=sys.stderr)
        return "unavailable", []

    upgrades = read_apt_upgrades()
    packages = []
    prioritized = sorted(installed, key=lambda name: (not name.startswith(APPLICATION_PREFIXES), name))
    for name in prioritized[:MAX_SOFTWARE_PACKAGES]:
        latest_version = upgrades.get(name) if upgrades is not None else None
        packages.append(
            {
                "name": name[:255],
                "version": installed[name][:255],
                "latest_version": latest_version[:255] if latest_version else None,
                "update_status": "available" if latest_version else "up_to_date" if upgrades is not None else "unknown",
            }
        )
    if len(installed) > MAX_SOFTWARE_PACKAGES:
        print(
            f"Software inventory limited to {MAX_SOFTWARE_PACKAGES} packages "
            f"(found {len(installed)} matching installed packages).",
            file=sys.stderr,
        )
    return ("checked" if upgrades is not None else "unknown"), packages


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path):
        super().__init__("localhost", timeout=5)
        self.socket_path = socket_path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


def collect_disks():
    results = []
    seen_mounts = set()
    try:
        mounts_file = open(HOST_MOUNTS, encoding="utf-8")
    except OSError as error:
        raise RuntimeError(f"Cannot read host mount table at {HOST_MOUNTS}: {error}") from error

    with mounts_file:
        for line in mounts_file:
            fields = line.split()
            if len(fields) < 3:
                continue
            mountpoint = decode_mount_field(fields[1])
            filesystem = fields[2].lower()
            normalized = mountpoint.replace("\\", "/").rstrip("/") or "/"
            if (
                normalized in seen_mounts
                or normalized == "/snap"
                or normalized.startswith("/snap/")
                or normalized == "/sys/firmware/efi/efivars"
                or filesystem in PSEUDO_FILESYSTEMS
            ):
                continue
            seen_mounts.add(normalized)
            host_path = os.path.join(HOST_ROOT, mountpoint.lstrip("/"))
            try:
                usage = psutil.disk_usage(host_path)
            except (PermissionError, OSError):
                continue
            results.append(
                {
                    "mountpoint": mountpoint,
                    "total": usage.total,
                    "used": usage.used,
                    "free": usage.free,
                    "percent": usage.percent,
                }
            )
    return results


def collect_ip_addresses():
    addresses = set()
    for interface_addresses in psutil.net_if_addrs().values():
        for address in interface_addresses:
            if address.family not in (socket.AF_INET, socket.AF_INET6):
                continue
            try:
                ip = ipaddress.ip_address(address.address.split("%", 1)[0])
            except ValueError:
                continue
            if not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast):
                addresses.add(ip.compressed)
    return sorted(addresses, key=lambda value: (ipaddress.ip_address(value).version, value))[:32]


def collect_containers():
    if not DOCKER_SOCKET:
        return False, []
    if not os.path.exists(DOCKER_SOCKET):
        print(f"Docker metrics unavailable: socket does not exist: {DOCKER_SOCKET}", file=sys.stderr)
        return False, []

    connection = UnixHTTPConnection(DOCKER_SOCKET)
    try:
        connection.request("GET", "/containers/json?all=1")
        response = connection.getresponse()
        body = response.read(4 * 1024 * 1024 + 1)
        if response.status != 200:
            raise RuntimeError(f"Docker API returned HTTP {response.status}: {body[:500].decode(errors='replace')}")
        if len(body) > 4 * 1024 * 1024:
            raise RuntimeError("Docker API response exceeds the 4 MiB limit.")
        data = json.loads(body)
        if not isinstance(data, list):
            raise RuntimeError("Docker API returned an invalid container list.")
        containers = []
        for container in data:
            if not isinstance(container, dict):
                continue
            names = container.get("Names", [])
            containers.append(
                {
                    "container_id": str(container.get("Id", ""))[:128],
                    "name": str(names[0] if names else "unknown").lstrip("/")[:255],
                    "image": str(container.get("Image", ""))[:512],
                    "state": str(container.get("State", ""))[:255],
                    "status": str(container.get("Status", ""))[:255],
                }
            )
        return True, containers
    except (OSError, http.client.HTTPException, json.JSONDecodeError, RuntimeError) as error:
        print(f"Docker metrics unavailable: {error}", file=sys.stderr)
        return False, []
    finally:
        connection.close()


def cscli_path():
    configured = os.environ.get("CSCLI_PATH", "").strip()
    if configured:
        path = shutil.which(configured) if not os.path.isabs(configured) else configured
        if not path or not os.path.isfile(path) or not os.access(path, os.X_OK):
            raise ValueError(f"CSCLI_PATH does not point to an executable: {configured}")
        return path

    path = shutil.which("cscli")
    if path:
        return path

    for path in (
        "/host/usr/bin/cscli",
        "/host/usr/local/bin/cscli",
        "/host/usr/sbin/cscli",
        "/host/bin/cscli",
        "/host/sbin/cscli",
    ):
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def cscli_config_path(cli_path):
    configured = os.environ.get("CSCLI_CONFIG", "").strip()
    if configured:
        if not os.path.isfile(configured):
            raise ValueError(f"CSCLI_CONFIG does not point to a file: {configured}")
        return configured

    if cli_path.startswith(HOST_ROOT + os.sep):
        config_path = os.path.join(HOST_ROOT, "etc/crowdsec/config.yaml")
    else:
        config_path = "/etc/crowdsec/config.yaml"
    return config_path if os.path.isfile(config_path) else None


def rewrite_host_config_paths(content):
    for path in ("/etc/crowdsec", "/var/lib/crowdsec", "/usr/local/lib/crowdsec"):
        content = re.sub(
            rf"(?<!/host){re.escape(path)}(?=/|[\s\"']|$)",
            HOST_ROOT + path,
            content,
        )
    content = re.sub(
        r"(?m)^([ \t]*log_media:[ \t]*)file([ \t]*(?:#.*)?)$",
        r"\1stdout\2",
        content,
    )
    return content


def stage_host_cscli_config(config_path, directory):
    config_path = os.path.realpath(config_path)
    if not config_path.startswith(HOST_ROOT + os.sep):
        raise ValueError("Host CrowdSec config must be under /host.")

    staged_path = os.path.join(directory, os.path.basename(config_path))
    for source_path, destination_path in (
        (config_path, staged_path),
        (config_path + ".local", staged_path + ".local"),
    ):
        if os.path.isfile(source_path):
            with open(source_path, encoding="utf-8") as source:
                content = rewrite_host_config_paths(source.read())
            with open(destination_path, "w", encoding="utf-8") as destination:
                destination.write(content)
    if not os.path.isfile(staged_path):
        raise ValueError(f"CrowdSec config file does not exist: {config_path}")
    return staged_path


def collect_crowdsec_list(cli_path, config_path, command, key):
    args = [cli_path]
    if config_path:
        args.extend(["--config", config_path])
    args.extend([*command, "-o", "json"])
    result = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(
            f"cscli {' '.join(command)} failed: {result.stderr.strip()}"
        )
    try:
        data = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as error:
        raise RuntimeError(f"cscli {' '.join(command)} returned invalid JSON.") from error
    if isinstance(data, dict):
        data = data.get(key, [])
    if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
        raise RuntimeError(f"cscli {' '.join(command)} did not return a valid list.")
    return data


def decision_summary(decision):
    scenario = decision.get("scenario") or decision.get("type") or "Unknown"
    return {
        "scenario": str(scenario)[:255],
        "scope": str(decision.get("scope") or "")[:128],
        "duration": str(decision.get("duration") or "")[:128],
    }


def collect_crowdsec(config):
    cli_path = cscli_path()
    if not cli_path:
        return None
    config_path = cscli_config_path(cli_path)
    if cli_path.startswith(HOST_ROOT + os.sep) and not config_path:
        return None

    def collect(config_path):
        decisions = collect_crowdsec_list(cli_path, config_path, ["decisions", "list"], "items")
        alerts = collect_crowdsec_list(cli_path, config_path, ["alerts", "list"], "items")
        bouncers = collect_crowdsec_list(cli_path, config_path, ["bouncers", "list"], "items")
        timestamp = datetime.now(timezone.utc).replace(microsecond=0)
        hostname = host_hostname()
        payload = {
            "schema_version": 1,
            "collector_type": "crowdsec",
            "host_id": config["host_id"],
            "hostname": hostname,
            "platform": f"{platform.system()} {platform.release()}",
            "collected_at": timestamp.isoformat(),
            "ip_addresses": collect_ip_addresses(),
            "active_decisions": len(decisions),
            "alerts_total": len(alerts),
            "bouncers_total": len(bouncers),
            "decisions": [decision_summary(item) for item in decisions[:20]],
        }
        filename = f"crowdsec-{config['host_id']}-{timestamp.strftime('%Y%m%dT%H%M%SZ')}.json"
        data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return hostname, filename, data

    if config_path and config_path.startswith(HOST_ROOT + os.sep):
        with tempfile.TemporaryDirectory(prefix="infrawatchtower-crowdsec-") as directory:
            staged_config = stage_host_cscli_config(config_path, directory)
            return collect(staged_config)
    return collect(config_path)


def upload_snapshot(config, data):
    request = Request(
        config["upload_url"],
        data=data,
        headers={
            "Authorization": f"Bearer {config['upload_token']}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=30) as response:
            if response.status not in (200, 201):
                raise RuntimeError(f"HTTPS upload failed with HTTP {response.status}.")
    except HTTPError as error:
        raise RuntimeError(f"HTTPS upload failed with HTTP {error.code}.") from error
    except URLError as error:
        raise RuntimeError(f"HTTPS upload failed: {error.reason}") from error


def collect_snapshot(config):
    net = psutil.net_io_counters()
    if net is None:
        raise RuntimeError("Host network counters are unavailable; run with network_mode: host.")
    ram = psutil.virtual_memory()
    docker_available, containers = collect_containers()
    software_scan_status, software = collect_software()
    timestamp = datetime.now(timezone.utc).replace(microsecond=0)
    hostname = host_hostname()
    payload = {
        "schema_version": 1,
        "host_id": config["host_id"],
        "hostname": hostname,
        "platform": f"{platform.system()} {platform.release()}",
        "collected_at": timestamp.isoformat(),
        "cpu_percent": psutil.cpu_percent(interval=1),
        "ram_total": ram.total,
        "ram_used": ram.used,
        "ram_percent": ram.percent,
        "net_bytes_sent": net.bytes_sent,
        "net_bytes_recv": net.bytes_recv,
        "ip_addresses": collect_ip_addresses(),
        "disks": collect_disks(),
        "docker_available": docker_available,
        "containers": containers,
        "software_scan_status": software_scan_status,
        "software": software,
    }
    filename = f"{config['host_id']}-{timestamp.strftime('%Y%m%dT%H%M%SZ')}.json"
    data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hostname, filename, data


def main():
    config = configuration()
    print(
        f"InfraWatch collector started for {config['host_id']}; "
        f"upload interval {config['interval']} seconds."
    )
    while True:
        started = time.monotonic()
        try:
            hostname, _, data = collect_snapshot(config)
            upload_snapshot(config, data)
            print(f"Metrics for {hostname} uploaded.")
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"Monitoring upload failed: {error}", file=sys.stderr)
        try:
            crowdsec = collect_crowdsec(config)
            if crowdsec:
                hostname, _, data = crowdsec
                upload_snapshot(config, data)
                print(f"CrowdSec metrics for {hostname} uploaded.")
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"CrowdSec metrics upload failed: {error}", file=sys.stderr)
        remaining = config["interval"] - (time.monotonic() - started)
        if remaining > 0:
            time.sleep(remaining)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Collector startup failed: {error}", file=sys.stderr)
        raise SystemExit(1)
