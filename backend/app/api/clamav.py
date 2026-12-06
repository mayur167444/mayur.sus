from pathlib import Path
from tempfile import NamedTemporaryFile

from fastapi import APIRouter, File, HTTPException, UploadFile

from app.services.clamav_service import scan_file

router = APIRouter(prefix="/scan/clamav", tags=["ClamAV Scanning"])

MAX_FILE_SIZE = 900 * 1024


@router.post("")
async def scan_uploaded_file(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="Filename is required",
        )

    safe_filename = Path(file.filename.replace("\\", "/")).name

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

        result["scan_status"] = result.pop("status")

        return {
            "status": "completed",
            "filename": safe_filename,
            **result,
        }

    except FileNotFoundError as error:
        raise HTTPException(
            status_code=500,
            detail="Unable to access the uploaded file",
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error),
        ) from error

    except RuntimeError as error:
        raise HTTPException(
            status_code=503,
            detail=str(error),
        ) from error

    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()

        await file.close()
