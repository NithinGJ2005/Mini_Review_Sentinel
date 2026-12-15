from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import tomllib


@dataclass
class SentinelConfig:
    exclude_dirs: set[str] = field(default_factory=set)
    max_file_bytes: int = 1_048_576
    max_total_bytes: int = 10_485_760
    max_files: int = 1000
    fail_on: str = "none"


def load_config(config_path: str | Path | None = None, search_dir: Path | None = None) -> SentinelConfig:
    cfg = SentinelConfig()
    candidates: list[Path] = []
    if config_path is not None:
        candidates.append(Path(config_path))
    else:
        base = search_dir or Path(".")
        candidates.extend([base / ".reviewsentinel.toml", base / "pyproject.toml"])

    for path in candidates:
        if not path.is_file():
            continue
        try:
            raw = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            continue
        section = raw.get("tool", {}).get("reviewsentinel", {}) if path.name == "pyproject.toml" else raw
        if not isinstance(section, dict) or not section:
            continue
        if isinstance(section.get("exclude_dirs"), list):
            cfg.exclude_dirs = {str(x) for x in section["exclude_dirs"] if str(x).strip()}
        if isinstance(section.get("max_file_bytes"), int) and section["max_file_bytes"] > 0:
            cfg.max_file_bytes = section["max_file_bytes"]
        if isinstance(section.get("max_total_bytes"), int) and section["max_total_bytes"] > 0:
            cfg.max_total_bytes = section["max_total_bytes"]
        if isinstance(section.get("max_files"), int) and section["max_files"] > 0:
            cfg.max_files = section["max_files"]
        if isinstance(section.get("fail_on"), str) and section["fail_on"] in {"none", "rejected", "high", "medium"}:
            cfg.fail_on = section["fail_on"]
        break

    return cfg
