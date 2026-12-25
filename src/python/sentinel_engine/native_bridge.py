"""ctypes bridge to the C++20 native shared library (libsentinel_core.so)."""

from __future__ import annotations

import ctypes
import json
import os
import threading
from pathlib import Path
from typing import Any


def _find_native_library() -> str:
    candidates: list[Path] = []
    env_lib = os.environ.get("SENTINEL_CORE_LIB")
    if env_lib:
        candidates.append(Path(env_lib))

    here = Path(__file__).resolve()
    repo_root = here.parents[3]
    candidates.extend(
        [
            repo_root / "build" / "cpp" / "libsentinel_core.so",
            here.parents[2] / "lib" / "libsentinel_core.so",
            Path("/opt/sentinel-os-lite/lib/libsentinel_core.so"),
            Path("/usr/local/lib/libsentinel_core.so"),
            Path("/usr/lib/libsentinel_core.so"),
        ]
    )

    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    raise FileNotFoundError(
        "Could not locate libsentinel_core.so. Build src/cpp or set SENTINEL_CORE_LIB."
    )


class NativeSentinelBridge:
    def __init__(self, lib_path: str | None = None) -> None:
        self._handle: int | None = None
        self._close_lock = threading.RLock()
        resolved = lib_path or _find_native_library()
        self._lib = ctypes.CDLL(resolved)

        self._lib.sentinel_create.restype = ctypes.c_void_p
        self._lib.sentinel_destroy.argtypes = [ctypes.c_void_p]

        self._lib.sentinel_collect_snapshot_json.argtypes = [ctypes.c_void_p]
        self._lib.sentinel_collect_snapshot_json.restype = ctypes.c_void_p

        self._lib.sentinel_detect_zombies_json.argtypes = [ctypes.c_void_p]
        self._lib.sentinel_detect_zombies_json.restype = ctypes.c_void_p

        self._lib.sentinel_fim_add_watch.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        self._lib.sentinel_fim_add_watch.restype = ctypes.c_int

        self._lib.sentinel_fim_remove_watch.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        self._lib.sentinel_fim_remove_watch.restype = ctypes.c_int

        self._lib.sentinel_fim_poll_events_json.argtypes = [ctypes.c_void_p]
        self._lib.sentinel_fim_poll_events_json.restype = ctypes.c_void_p

        self._lib.sentinel_fim_stat_hash_json.argtypes = [ctypes.c_char_p]
        self._lib.sentinel_fim_stat_hash_json.restype = ctypes.c_void_p

        self._lib.sentinel_run_syscall_demo_json.restype = ctypes.c_void_p

        self._lib.sentinel_free_string.argtypes = [ctypes.c_void_p]
        self._lib.sentinel_free_string.restype = None

        self._handle = self._lib.sentinel_create()
        if not self._handle:
            raise RuntimeError("sentinel_create() returned NULL")

    def close(self) -> None:
        # Take the handle under a lock: destroying it twice from two threads is a double free.
        with self._close_lock:
            handle, self._handle = self._handle, None
        if handle:
            self._lib.sentinel_destroy(handle)

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _consume_json_ptr(self, ptr: int | None) -> dict[str, Any]:
        if not ptr:
            raise RuntimeError("Native library returned NULL JSON pointer")
        try:
            raw = ctypes.cast(ptr, ctypes.c_char_p).value
            if not raw:
                return {}
            return json.loads(raw.decode("utf-8", errors="replace"))
        finally:
            self._lib.sentinel_free_string(ptr)

    def collect_snapshot(self) -> dict[str, Any]:
        return self._consume_json_ptr(self._lib.sentinel_collect_snapshot_json(self._handle))

    def detect_zombies(self) -> dict[str, Any]:
        return self._consume_json_ptr(self._lib.sentinel_detect_zombies_json(self._handle))

    def add_fim_watch(self, path: str) -> bool:
        return bool(self._lib.sentinel_fim_add_watch(self._handle, path.encode("utf-8")))

    def remove_fim_watch(self, path: str) -> bool:
        return bool(self._lib.sentinel_fim_remove_watch(self._handle, path.encode("utf-8")))

    def poll_fim_events(self) -> dict[str, Any]:
        return self._consume_json_ptr(self._lib.sentinel_fim_poll_events_json(self._handle))

    def stat_hash(self, path: str) -> dict[str, Any]:
        return self._consume_json_ptr(self._lib.sentinel_fim_stat_hash_json(path.encode("utf-8")))

    def run_syscall_demo(self) -> dict[str, Any]:
        return self._consume_json_ptr(self._lib.sentinel_run_syscall_demo_json())
