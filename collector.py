#!/usr/bin/env python3
"""Collect host metrics and upload InfraWatch JSON snapshots over SFTP."""

import http.client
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
from pathlib import PurePosixPath
from urllib.parse import quote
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
    host = required_env("SFTP_HOST")
    username = required_env("SFTP_USERNAME")
    password = required_env("SFTP_PASSWORD")
    host_id = safe_host_id(required_env("HOST_ID"))
    try:
        port = int(os.environ.get("SFTP_PORT", "22"))
        interval = int(os.environ.get("INTERVAL_SECONDS", "3600"))
    except ValueError as error:
        raise ValueError("SFTP_PORT and INTERVAL_SECONDS must be integers.") from error
    if not 1 <= port <= 65535:
        raise ValueError("SFTP_PORT must be between 1 and 65535.")
    if interval < 10:
        raise ValueError("INTERVAL_SECONDS must be at least 10.")

    remote_dir = os.environ.get("SFTP_REMOTE_DIR", "/monitor").strip()
    parts = [part for part in remote_dir.replace("\\", "/").split("/") if part]
    if any(part in {".", ".."} for part in parts):
        raise ValueError("SFTP_REMOTE_DIR cannot contain relative path segments.")
    return {
        "host": host,
        "port": port,
        "username": username,
        "password": password,
        "host_id": host_id,
        "interval": interval,
        "remote_dir": "/" + "/".join(parts),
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


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path):
        super().__init__("localhost", timeout=5)
        self.socket_path = socket_path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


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


def sftp_url(config, filename):
    if not filename or "/" in filename or "\\" in filename:
        raise ValueError("Invalid SFTP filename.")
    parts = [part for part in PurePosixPath(config["remote_dir"]).parts if part != "/"]
    remote_path = "/".join(quote(part, safe="") for part in parts + [filename])
    host = f"[{config['host']}]" if ":" in config["host"] else config["host"]
    return f"sftp://{host}:{config['port']}/{remote_path}"


def curl_config_value(value):
    if "\r" in value or "\n" in value:
        raise ValueError("SFTP configuration values cannot contain line breaks.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def upload_with_curl(config, data, filename):
    curl = shutil.which("curl")
    if curl is None:
        raise RuntimeError("curl is not installed in the collector image.")
    curl_config = "\n".join(
        [
            f"url = {curl_config_value(sftp_url(config, filename))}",
            f"user = {curl_config_value(config['username'] + ':' + config['password'])}",
            'upload-file = "-"',
            "insecure",
            "silent",
            "show-error",
            "fail",
            "connect-timeout = 30",
            "max-time = 120",
        ]
    )
    config_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix="infrawatchtower-curl-",
            delete=False,
        ) as handle:
            config_path = handle.name
            handle.write(curl_config)
        result = subprocess.run(
            [curl, "--config", config_path],
            input=data,
            capture_output=True,
            timeout=130,
            check=False,
        )
        if result.returncode:
            detail = result.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"SFTP upload failed (curl exit {result.returncode}): {detail}")
    finally:
        if config_path is not None:
            try:
                os.unlink(config_path)
            except FileNotFoundError:
                pass


def collect_snapshot(config):
    net = psutil.net_io_counters()
    if net is None:
        raise RuntimeError("Host network counters are unavailable; run with network_mode: host.")
    ram = psutil.virtual_memory()
    docker_available, containers = collect_containers()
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
        "disks": collect_disks(),
        "docker_available": docker_available,
        "containers": containers,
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
            hostname, filename, data = collect_snapshot(config)
            upload_with_curl(config, data, filename)
            print(f"Metrics for {hostname} uploaded: {filename}")
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"Monitoring upload failed: {error}", file=sys.stderr)
        try:
            crowdsec = collect_crowdsec(config)
            if crowdsec:
                hostname, filename, data = crowdsec
                upload_with_curl(config, data, filename)
                print(f"CrowdSec metrics for {hostname} uploaded: {filename}")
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
