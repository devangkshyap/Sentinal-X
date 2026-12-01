from __future__ import annotations

import logging
from typing import Any

from backend.app.services.scan_service import ScannerUnavailableError, _secprobebe_root

logger = logging.getLogger(__name__)


def _repository_class() -> Any:
    import sys

    engine_path = str(_secprobe_root())
    if engine_path not in sys.path:
        sys.path.insert(0, engine_path)
    try:
        from scanner.storage.repository import StorageRepository
    except Exception as exc:
        logger.exception("Failed to load the secprobe storage repository.")
        raise ScannerUnavailableError("secprobe storage could not be loaded.") from exc
    return StorageRepository


class FindingService:
    def list_findings(self, scan_id: str) -> list[dict[str, Any]]:
        repository_class = _repository_class()
        with repository_class() as repository:
            return repository.list_findings(scan_id)

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        repository_class = _repository_class()
        with repository_class() as repository:
            return repository.get_finding(finding_id)
