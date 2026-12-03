# cache_manager.py - Result caching with TTL, code-version invalidation and JSON storage
import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, Optional

from config import get_config
from logger import get_logger

logger = get_logger()

# Bumped when the *shape* of cached payloads changes in a way the fingerprint
# cannot see (e.g. renamed keys inside a module).
CACHE_SCHEMA_VERSION = "3"

# Results that must never be cached: caching a transient failure poisons every
# later scan of that target for the whole TTL window.
_NEVER_CACHE_STATUS = {"error", "failed", "unavailable"}


def _code_fingerprint() -> str:
    """Fingerprint the module sources so edits invalidate stale cached intel.

    Without this, improving a module had no visible effect until the TTL expired:
    the orchestrator happily replayed yesterday's (wrong) answers from disk.
    """
    root = Path(__file__).resolve().parent / "functions"
    digest = hashlib.sha256()
    try:
        for path in sorted(root.glob("*.py")):
            stat = path.stat()
            digest.update(f"{path.name}:{int(stat.st_mtime)}:{stat.st_size}".encode())
        return digest.hexdigest()[:16]
    except OSError:
        return "unknown"


class CacheManager:
    """Manages result caching with TTL."""

    def __init__(self):
        self.config = get_config().cache
        self.cache_dir = Path(self.config.cache_dir)
        self.cache_dir.mkdir(exist_ok=True)
        self.enabled = self.config.enabled
        self.fingerprint = _code_fingerprint()

    def _get_cache_key(self, module: str, target: str, params: dict = None) -> str:
        key_str = json.dumps(
            {
                "v": CACHE_SCHEMA_VERSION,
                "code": self.fingerprint,
                "module": module,
                "target": target,
                "params": params or {},
            },
            sort_keys=True,
            default=str,
        )
        return hashlib.sha256(key_str.encode()).hexdigest()

    def _get_cache_file(self, cache_key: str) -> Path:
        return self.cache_dir / f"{cache_key}.json"

    def _is_cache_valid(self, cache_file: Path) -> bool:
        if not cache_file.exists():
            return False
        return (time.time() - cache_file.stat().st_mtime) < self.config.ttl_hours * 3600

    @staticmethod
    def _should_cache(data: Any) -> bool:
        if not isinstance(data, dict):
            return True
        status = str(data.get("status", "")).lower()
        return status not in _NEVER_CACHE_STATUS

    def get(self, module: str, target: str, params: dict = None) -> Optional[Any]:
        if not self.enabled:
            return None
        cache_file = self._get_cache_file(self._get_cache_key(module, target, params))
        try:
            if self._is_cache_valid(cache_file):
                with open(cache_file, encoding="utf-8") as handle:
                    result = json.load(handle)
                logger.debug(f"[CACHE HIT] {module} for {target}")
                return result
            if cache_file.exists():
                cache_file.unlink()
                logger.debug(f"[CACHE EXPIRED] {module} for {target}")
        except (OSError, ValueError) as exc:
            logger.warning(f"[CACHE] Failed to read cache: {exc}")
            try:
                cache_file.unlink()
            except OSError:
                pass
        return None

    def set(self, module: str, target: str, data: Any, params: dict = None) -> None:
        if not self.enabled or not self._should_cache(data):
            return
        cache_file = self._get_cache_file(self._get_cache_key(module, target, params))
        try:
            with open(cache_file, "w", encoding="utf-8") as handle:
                # JSON instead of pickle: a cache directory is not a trusted
                # input, and unpickling it is remote-code-execution by design.
                json.dump(data, handle, default=str)
            logger.debug(f"[CACHE SET] {module} for {target}")
            self._cleanup_old_cache()
        except (OSError, TypeError, ValueError) as exc:
            logger.warning(f"[CACHE] Failed to write cache: {exc}")

    def _cleanup_old_cache(self) -> None:
        try:
            files = list(self.cache_dir.glob("*.json"))
            max_size_bytes = self.config.max_cache_size_mb * 1024 * 1024
            total = sum(f.stat().st_size for f in files)
            if total <= max_size_bytes:
                return
            for cache_file in sorted(files, key=lambda f: f.stat().st_mtime):
                if total <= max_size_bytes:
                    break
                total -= cache_file.stat().st_size
                cache_file.unlink()
                logger.debug(f"[CACHE CLEANUP] Removed {cache_file.name}")
        except OSError as exc:
            logger.warning(f"[CACHE CLEANUP ERROR] {exc}")

    def clear(self, module: str = None, target: str = None) -> int:
        """Clear all cache entries, or only those for a module/target."""
        removed = 0
        try:
            if module is None and target is None:
                files = list(self.cache_dir.glob("*.json"))
                # Drop pre-v3 pickle caches so upgrades do not leave stale data.
                for legacy in self.cache_dir.glob("*.cache"):
                    try:
                        legacy.unlink()
                        removed += 1
                    except OSError:
                        pass
            else:
                wanted = (module or "").lower()
                wanted_target = (target or "").lower()
                files = []
                for cache_file in self.cache_dir.glob("*.json"):
                    try:
                        with open(cache_file, encoding="utf-8") as handle:
                            payload = json.load(handle)
                    except (OSError, ValueError):
                        files.append(cache_file)
                        continue
                    if module and wanted not in str(payload.get("module", "")).lower():
                        continue
                    if target and wanted_target not in str(payload.get("target", "")).lower():
                        continue
                    files.append(cache_file)
            for cache_file in files:
                cache_file.unlink()
                removed += 1
            logger.info(f"[CACHE] Cleared {removed} cache file(s)")
        except OSError as exc:
            logger.warning(f"[CACHE CLEAR ERROR] {exc}")
        return removed

    def get_stats(self) -> Dict[str, Any]:
        try:
            files = list(self.cache_dir.glob("*.json"))
            total_size = sum(f.stat().st_size for f in files)
            return {
                "cache_files": len(files),
                "total_size_mb": round(total_size / (1024 * 1024), 2),
                "ttl_hours": self.config.ttl_hours,
                "cache_dir": str(self.cache_dir),
                "code_fingerprint": self.fingerprint,
            }
        except OSError as exc:
            logger.warning(f"[CACHE STATS ERROR] {exc}")
            return {}


_cache_manager = None


def get_cache_manager() -> CacheManager:
    global _cache_manager
    if _cache_manager is None:
        _cache_manager = CacheManager()
    return _cache_manager
