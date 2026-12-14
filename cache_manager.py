# cache_manager.py - Result caching with TTL, code-version invalidation and JSON storage
import hashlib
import json
import os
import tempfile
import threading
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
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.enabled = self.config.enabled
        self.fingerprint = _code_fingerprint()
        self._lock = threading.RLock()
        self._index_file = self.cache_dir / "_index.json"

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

    def _load_index(self) -> Dict[str, Dict[str, str]]:
        if not self._index_file.exists():
            return {}
        try:
            with open(self._index_file, encoding="utf-8") as handle:
                data = json.load(handle)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_index(self, index: Dict[str, Dict[str, str]]) -> None:
        self._atomic_write_json(self._index_file, index)

    def _atomic_write_json(self, path: Path, payload: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                # JSON instead of pickle: a cache directory is not a trusted
                # input, and unpickling it is remote-code-execution by design.
                json.dump(payload, handle, default=str)
            os.replace(tmp_name, path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def get(self, module: str, target: str, params: dict = None) -> Optional[Any]:
        if not self.enabled:
            return None
        cache_file = self._get_cache_file(self._get_cache_key(module, target, params))
        with self._lock:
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
        cache_key = self._get_cache_key(module, target, params)
        cache_file = self._get_cache_file(cache_key)
        with self._lock:
            try:
                self._atomic_write_json(cache_file, data)
                index = self._load_index()
                index[cache_key] = {"module": str(module), "target": str(target)}
                self._save_index(index)
                logger.debug(f"[CACHE SET] {module} for {target}")
                self._cleanup_old_cache()
            except (OSError, TypeError, ValueError) as exc:
                logger.warning(f"[CACHE] Failed to write cache: {exc}")

    def _cleanup_old_cache(self) -> None:
        try:
            files = [f for f in self.cache_dir.glob("*.json") if f.name != "_index.json"]
            max_size_bytes = self.config.max_cache_size_mb * 1024 * 1024
            sized = []
            total = 0
            for f in files:
                try:
                    st = f.stat()
                    sized.append((st.st_mtime, st.st_size, f))
                    total += st.st_size
                except OSError:
                    continue
            if total <= max_size_bytes:
                return
            index = self._load_index()
            index_dirty = False
            for _, fsize, cache_file in sorted(sized, key=lambda item: item[0]):
                if total <= max_size_bytes:
                    break
                try:
                    cache_file.unlink()
                    total -= fsize
                    if cache_file.stem in index:
                        index.pop(cache_file.stem, None)
                        index_dirty = True
                    logger.debug(f"[CACHE CLEANUP] Removed {cache_file.name}")
                except OSError:
                    continue
            if index_dirty:
                self._save_index(index)
        except OSError as exc:
            logger.warning(f"[CACHE CLEANUP ERROR] {exc}")

    def clear(self, module: str = None, target: str = None) -> int:
        """Clear all cache entries, or only those for a module/target."""
        removed = 0
        with self._lock:
            try:
                index = self._load_index()
                if module is None and target is None:
                    files = [f for f in self.cache_dir.glob("*.json") if f.name != "_index.json"]
                    # Drop pre-v3 pickle caches so upgrades do not leave stale data.
                    for legacy in self.cache_dir.glob("*.cache"):
                        try:
                            legacy.unlink()
                            removed += 1
                        except OSError:
                            pass
                    if self._index_file.exists():
                        try:
                            self._index_file.unlink()
                        except OSError:
                            pass
                    index = {}
                else:
                    wanted = (module or "").lower()
                    wanted_target = (target or "").lower()
                    files = []
                    for cache_file in self.cache_dir.glob("*.json"):
                        if cache_file.name == "_index.json":
                            continue
                        meta = index.get(cache_file.stem, {})
                        mod_val = str(meta.get("module", "")).lower()
                        tgt_val = str(meta.get("target", "")).lower()
                        if not meta:
                            try:
                                with open(cache_file, encoding="utf-8") as handle:
                                    payload = json.load(handle)
                                if isinstance(payload, dict):
                                    mod_val = str(payload.get("module", "")).lower()
                                    tgt_val = str(payload.get("target", "")).lower()
                            except (OSError, ValueError):
                                files.append(cache_file)
                                continue
                        if module and wanted not in mod_val:
                            continue
                        if target and wanted_target not in tgt_val:
                            continue
                        files.append(cache_file)
                for cache_file in files:
                    try:
                        cache_file.unlink()
                        removed += 1
                        index.pop(cache_file.stem, None)
                    except OSError:
                        pass
                if (module is not None or target is not None) and self._index_file.exists():
                    self._save_index(index)
                logger.info(f"[CACHE] Cleared {removed} cache file(s)")
            except OSError as exc:
                logger.warning(f"[CACHE CLEAR ERROR] {exc}")
        return removed

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            try:
                files = [f for f in self.cache_dir.glob("*.json") if f.name != "_index.json"]
                total_size = sum(f.stat().st_size for f in files if f.exists())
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
