import importlib.util
import os
import shutil
from pathlib import Path

from fastapi import APIRouter

router = APIRouter(prefix="/integrations", tags=["Integrations"])


def check_log_source(name: str, env_name: str) -> dict:
    log_path = os.getenv(env_name)

    if not log_path:
        return {"name": name, "status": "not_configured",
                "message": f"{env_name} is not configured"}

    path = Path(log_path).expanduser()

    if not path.is_file() or not os.access(path, os.R_OK):
        return {"name": name, "status": "unavailable",
                "message": "Log file missing or unreadable"}

    return {"name": name, "status": "connected",
            "message": "Log file exists and is readable"}


def check_binary(name: str, binary: str) -> dict:
    executable = shutil.which(binary)

    if not executable:
        return {"name": name, "status": "unavailable",
                "message": f"{binary} executable not found"}

    return {"name": name, "status": "available",
            "message": "Executable found"}


@router.get("/health")
async def integration_health():
    results = [
        check_log_source("Suricata", "SURICATA_EVE_LOG_PATH"),
        check_log_source("Snort", "SNORT_ALERT_LOG_PATH"),
        check_log_source("Cowrie", "COWRIE_LOG_PATH"),
        check_log_source("Wazuh", "WAZUH_ALERT_LOG_PATH"),
        check_binary("ClamAV", "clamscan"),
        check_binary("osquery", "osqueryi"),
        {
            "name": "YARA",
            "status": "available" if importlib.util.find_spec("yara") else "unavailable",
            "message": "Python YARA module available" if importlib.util.find_spec("yara") else "Python YARA module not found",
        },
    ]

    return {
        "status": "healthy",
        "integrations": results,
        "total": len(results),
        "available": sum(item["status"] in ("connected", "available") for item in results),
    }
