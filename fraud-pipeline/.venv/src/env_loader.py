# env_loader.py — tiny .env reader, no third-party dependency
import os
from pathlib import Path

def load_env(path: str | Path = ".env", into_environ: bool = True) -> dict:
    """Read KEY=value lines from a .env file. Returns a dict; also injects
    into os.environ by default. Missing file is a clear error, not a silent {}."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(
            f"No .env file at {p.resolve()}. Create one with your secrets "
            f"(e.g. FRAUD_SALT=...). It must be gitignored."
        )
    values = {}
    for lineno, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f".env line {lineno} is not KEY=value: {raw!r}")
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip().strip('"').strip("'")
        values[key] = val
        if into_environ:
            os.environ.setdefault(key, val)
    return values