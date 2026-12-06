import json
import shutil
import subprocess


OSQUERY_BINARY = "/usr/local/bin/osqueryi"

ALLOWED_QUERIES = {
    "os_version": "SELECT name, version, platform FROM os_version;",
    "system_info": "SELECT hostname, cpu_brand, physical_memory FROM system_info;",
    "users": "SELECT username, uid, gid, directory, shell FROM users;",
    "processes": "SELECT pid, name, path, cmdline FROM processes;",
    "listening_ports": "SELECT pid, port, protocol, family, address FROM listening_ports;",
    "launchd": "SELECT name, path, label, program, run_at_load, keep_alive FROM launchd;",
    "installed_apps": "SELECT name, path, bundle_identifier, bundle_short_version, bundle_version, category FROM apps;",
}


def run_osquery_query(query_name: str) -> list[dict]:
    """Execute an approved read-only osquery query."""

    if query_name not in ALLOWED_QUERIES:
        raise ValueError("Unsupported osquery query")

    binary = shutil.which("osqueryi") or (
        OSQUERY_BINARY if shutil.which(OSQUERY_BINARY) else None
    )

    if not binary:
        raise RuntimeError("osqueryi executable not found")

    try:
        result = subprocess.run(
            [binary, "--json", ALLOWED_QUERIES[query_name]],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("osquery query timed out") from error

    if result.returncode != 0:
        raise RuntimeError(
            f"osquery query failed: {result.stderr.strip()}"
        )

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Invalid JSON returned by osquery") from error

    if not isinstance(data, list) or not all(
        isinstance(row, dict) for row in data
    ):
        raise RuntimeError("Unexpected osquery result format")

    return data
