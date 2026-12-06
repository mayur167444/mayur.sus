
import re
import tempfile
from pathlib import Path
from tempfile import NamedTemporaryFile

import yara
from fastapi import APIRouter, File, HTTPException, UploadFile
from pydantic import BaseModel

from app.services.yara_service import (
    RULES_DIR,
    scan_file,
    validate_yara_rule,
)

router = APIRouter(prefix="/scan/yara", tags=["YARA Scanning"])

MAX_FILE_SIZE = 900 * 1024  # 900 KB
MAX_RULE_SIZE = 64 * 1024  # 64 KB

CUSTOM_RULES_DIR = RULES_DIR / "custom"


class YARARuleValidationRequest(BaseModel):
    rule_content: str


class YARARuleSaveRequest(BaseModel):
    filename: str
    rule_content: str


@router.post("/validate")
async def validate_rule(request: YARARuleValidationRequest):
    rule_size = len(request.rule_content.encode("utf-8"))

    if rule_size > MAX_RULE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="YARA rule exceeds the 64 KB size limit",
        )

    return validate_yara_rule(request.rule_content)


@router.post("/rules")
async def save_custom_rule(request: YARARuleSaveRequest):
    filename = request.filename.strip()

    if not re.fullmatch(r"[A-Za-z0-9_-]+\.yar", filename):
        raise HTTPException(
            status_code=400,
            detail="Invalid rule filename",
        )

    rule_size = len(request.rule_content.encode("utf-8"))

    if rule_size > MAX_RULE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="YARA rule exceeds the 64 KB size limit",
        )

    validation = validate_yara_rule(request.rule_content)

    if not validation["valid"]:
        raise HTTPException(
            status_code=422,
            detail=validation["error"],
        )

    CUSTOM_RULES_DIR.mkdir(parents=True, exist_ok=True)

    rule_path = CUSTOM_RULES_DIR / filename
    rule_name = filename.removesuffix(".yar")

    if rule_path.exists():
        raise HTTPException(
            status_code=409,
            detail="A custom rule with this filename already exists",
        )

    existing_rules = {
        path.stem: str(path)
        for rules_dir in (RULES_DIR, CUSTOM_RULES_DIR)
        for path in rules_dir.glob("*.yar")
    }

    if rule_name in existing_rules:
        raise HTTPException(
            status_code=409,
            detail="A rule with this name already exists",
        )

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".tmp",
            dir=CUSTOM_RULES_DIR,
            delete=False,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            temp_file.write(request.rule_content)

        existing_rules[rule_name] = str(temp_path)

        yara.compile(filepaths=existing_rules)

        temp_path.replace(rule_path)
        temp_path = None

    except yara.Error as error:
        raise HTTPException(
            status_code=422,
            detail=f"Rule conflicts with an existing rule: {error}",
        ) from error

    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()

    return {
        "status": "saved",
        "filename": filename,
        "path": f"custom/{filename}",
    }


@router.get("/rules")
async def list_custom_rules():
    CUSTOM_RULES_DIR.mkdir(parents=True, exist_ok=True)

    rules = []

    for path in sorted(CUSTOM_RULES_DIR.glob("*.yar")):
        rules.append({
            "filename": path.name,
            "size_bytes": path.stat().st_size,
            "rule_name": path.stem,
        })

    return {
        "total": len(rules),
        "rules": rules,
    }
@router.delete("/rules/{filename}")
async def delete_custom_rule(filename: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.yar", filename):
        raise HTTPException(
            status_code=400,
            detail="Invalid rule filename",
        )

    rule_path = CUSTOM_RULES_DIR / filename

    if not rule_path.is_file():
        raise HTTPException(
            status_code=404,
            detail="Custom YARA rule not found",
        )

    rule_path.unlink()

    return {
        "status": "deleted",
        "filename": filename,
    }


@router.post("")
async def scan_uploaded_file(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="Filename is required",
        )

    safe_filename = Path(
        file.filename.replace("\\", "/")
    ).name

    temp_path = None

    try:
        with NamedTemporaryFile(delete=False) as temp_file:
            temp_path = Path(temp_file.name)
            size = 0

            while chunk := await file.read(64 * 1024):
                size += len(chunk)

                if size > MAX_FILE_SIZE:
                    raise HTTPException(
                        status_code=413,
                        detail="File exceeds the 900 KB upload limit",
                    )

                temp_file.write(chunk)

        result = scan_file(
            str(temp_path),
            original_filename=safe_filename,
        )

        return {
            "status": "completed",
            "filename": safe_filename,
            **result,
        }

    except FileNotFoundError as error:
        raise HTTPException(
            status_code=500,
            detail="YARA rules unavailable",
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error),
        ) from error

    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()

        await file.close()
