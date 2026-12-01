import os
import json
import logging
from scanner.core.config import get_product_env

logger = logging.getLogger(__name__)
try:
    import redis
except ImportError:
    redis = None

class RedisStateManager:
    """Manages scan state in Redis so API and Worker containers stay in sync. Falls back to in-memory during tests."""
    
    def __init__(self):
        redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
        self._fallback_db = {}
        self._redis_failed = True
        self.client = None
        redis_enabled = get_product_env("SECPROBE_ENABLE_REDIS", "").strip().lower() in {"1", "true", "yes", "on"}
        if not redis_enabled:
            logger.info("Redis state disabled; using in-memory scan state.")
            return
        if redis is None:
            logger.warning("redis package is not installed; using in-memory scan state.")
            return
        self.client = redis.from_url(redis_url, decode_responses=True)
        self._redis_failed = False

    def _execute(self, func, *args, **kwargs):
        if self._redis_failed:
            return None
        try:
            return func(*args, **kwargs)
        except Exception as e:
            logger.warning(f"Redis connection failed, falling back to in-memory storage: {e}")
            self._redis_failed = True
            return None

    def set_scan_state(self, scan_id: str, state: dict):
        res = None
        if self.client is not None:
            res = self._execute(self.client.hset, "SecProbe A:scans", scan_id, json.dumps(state))
        if res is None:
            self._fallback_db[scan_id] = json.dumps(state)

    def get_scan_state(self, scan_id: str) -> dict:
        data = None
        if self.client is not None:
            data = self._execute(self.client.hget, "SecProbe A:scans", scan_id)
        if data is None:
            data = self._fallback_db.get(scan_id)
        return json.loads(data) if data else None

    def get_all_scans(self) -> list:
        all_scans = None
        if self.client is not None:
            all_scans = self._execute(self.client.hgetall, "SecProbe A:scans")
        if all_scans is None:
            return [json.loads(v) for v in self._fallback_db.values()]
        return [json.loads(v) for v in all_scans.values()]

    def health_status(self) -> dict:
        """Return safe Redis state-manager health metadata without exposing credentials."""
        enabled = get_product_env("SECPROBE_ENABLE_REDIS", "").strip().lower() in {"1", "true", "yes", "on"}
        if not enabled:
            return {
                "enabled": False,
                "mode": "in_memory",
                "status": "disabled",
                "package_available": redis is not None,
            }
        if redis is None or self.client is None:
            return {
                "enabled": True,
                "mode": "in_memory",
                "status": "fallback",
                "package_available": redis is not None,
            }
        try:
            if not self._redis_failed and self.client.ping():
                return {
                    "enabled": True,
                    "mode": "redis",
                    "status": "connected",
                    "package_available": True,
                }
        except Exception:
            self._redis_failed = True
        return {
            "enabled": True,
            "mode": "in_memory",
            "status": "fallback",
            "package_available": True,
        }
