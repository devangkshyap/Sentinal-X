import os
import asyncio
import base64
import binascii
import logging
import tempfile
from celery import Celery
from werkzeug.utils import secure_filename

# Initialize Celery
redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
app = Celery('secprobe_worker', broker=redis_url, backend=redis_url)

# Import the heavy scanning logic
from api_server import _load_scan_for_response, _set_scan_state, run_scan

logger = logging.getLogger(__name__)

_API_UPLOAD_EXTENSIONS = {
    "openapi": {".yaml", ".yml", ".json"},
    "postman": {".json"},
    "har": {".har", ".json"},
    "graphql": {".graphql", ".gql", ".json"},
}


def _materialize_api_uploads(import_config):
    imports = dict(import_config or {})
    uploads = imports.pop("api_uploads", [])
    staged_paths = []
    if not isinstance(uploads, list):
        raise ValueError("API upload payload must be a list.")

    try:
        for upload in uploads:
            if not isinstance(upload, dict):
                raise ValueError("Invalid API upload entry.")
            importer = upload.get("importer")
            filename = secure_filename(str(upload.get("filename") or ""))
            extension = os.path.splitext(filename)[1].lower()
            encoded = upload.get("content_base64")
            if (
                importer not in _API_UPLOAD_EXTENSIONS
                or not filename
                or extension not in _API_UPLOAD_EXTENSIONS[importer]
                or not isinstance(encoded, str)
            ):
                raise ValueError("Unsupported API upload entry.")
            try:
                content = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ValueError("Invalid API upload content encoding.") from exc
            if not content or len(content) > 10 * 1024 * 1024:
                raise ValueError("API upload content has an invalid size.")
            with tempfile.NamedTemporaryFile(
                mode="wb",
                suffix=extension,
                prefix="secprobe-api-",
                delete=False,
            ) as staged:
                staged.write(content)
                staged_paths.append(staged.name)
            imports.setdefault(importer, []).append(staged.name)
        return imports, staged_paths
    except Exception:
        _remove_staged_uploads(staged_paths)
        raise


def _remove_staged_uploads(paths):
    for path in paths:
        try:
            os.unlink(path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            logger.warning("Unable to remove staged API upload (%s).", type(exc).__name__)


@app.task(bind=True)
def run_dast_scan_task(
    self,
    scan_id,
    target_url,
    depth,
    timeout,
    auth_config,
    scan_mode,
    import_config,
    sequence_config,
    nuclei_enabled=None,
    safety_mode="safe",
    allow_private_targets=False,
    profile=None,
):
    """Celery task for distributed DAST scanning."""
    staged_paths = []
    try:
        import_config, staged_paths = _materialize_api_uploads(import_config)
        if os.environ.get("SECPROBE_A_ENABLE_POSTGRES", "").strip().lower() in {
            "1", "true", "yes", "on"
        }:
            from scanner.storage.pg_database import PostgresManager

            PostgresManager.initialize_pool()
        
        existing_state = _load_scan_for_response(scan_id) or {}
        _set_scan_state(
            scan_id,
            {**existing_state, "status": "running", "target": target_url},
        )
        
        async def execute_scan():
            await asyncio.to_thread(
                run_scan,
                scan_id,
                target_url,
                depth,
                timeout,
                auth_config,
                scan_mode,
                import_config,
                sequence_config,
                nuclei_enabled,
                safety_mode,
                allow_private_targets,
                profile,
            )

        asyncio.run(execute_scan())
        
        return {"status": "SUCCESS", "scan_id": scan_id}
    except Exception as e:
        existing_state = _load_scan_for_response(scan_id) or {}
        _set_scan_state(
            scan_id,
            {**existing_state, "status": "failed", "error": str(e)},
        )
        return {"status": "FAILED", "error": str(e)}
    finally:
        _remove_staged_uploads(staged_paths)
