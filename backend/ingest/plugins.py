import importlib.util
from pathlib import Path
from typing import Any, Callable, Optional

from backend.config import DATA_DIR

PLUGINS_DIR = DATA_DIR / "plugins"
PLUGINS_DIR.mkdir(parents=True, exist_ok=True)

_LOADED_PLUGINS: list[tuple[str, Callable[..., Optional[dict[str, Any]]]]] = []
_INITIALIZED = False


def reload_plugins() -> list[str]:
    global _LOADED_PLUGINS, _INITIALIZED
    _LOADED_PLUGINS = []
    for path in sorted(PLUGINS_DIR.glob("*.py")):
        if path.name.startswith("_"):
            continue
        try:
            spec = importlib.util.spec_from_file_location(f"pcap_plugin_{path.stem}", path)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                fn = getattr(mod, "dissect", None)
                if callable(fn):
                    _LOADED_PLUGINS.append((path.stem, fn))
        except Exception:
            continue
    _INITIALIZED = True
    return [name for name, _ in _LOADED_PLUGINS]


def run_dissector_plugins(
    raw_bytes: bytes,
    sport: Optional[int],
    dport: Optional[int],
    app_payload: bytes,
) -> Optional[dict[str, Any]]:
    if not _INITIALIZED:
        reload_plugins()
    for name, fn in _LOADED_PLUGINS:
        try:
            res = fn(raw_bytes, sport, dport, app_payload)
            if isinstance(res, dict) and res:
                res.setdefault("plugin", name)
                return res
        except Exception:
            continue
    return None
