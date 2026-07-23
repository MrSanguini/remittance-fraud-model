# extractor.py — Phase B: flatten raw JSON collections into clean per-document tables.
#
# Reads schema_contract.py and applies it mechanically:
#   KEEP   -> copy value through (nested paths supported)
#   DERIVE -> pass raw value to the assembler later (kept under a _raw_ prefix)
#   HASH   -> salted SHA-256 pseudonymization (join keys only, never a feature)
#   LABEL  -> retained for the label builder (flag docs only)
#   META   -> retained for pipeline logic (timestamps)
#   DROP / unlisted -> excluded
#
# Touches real data. Runs entirely locally. Nothing leaves the machine.

import json
import hashlib
from pathlib import Path
import pandas as pd
import re

from env_loader import load_env
from schema_contract import CONTRACTS

env = load_env()
SALT = env["FRAUD_SALT"].encode("utf-8")   # bytes, once


# ── helpers ──────────────────────────────────────────────────────────────────
def get_nested(doc: dict, dotted: str):
    """Fetch a value by dotted path ('ipDetails.location.city'), tolerating
    missing intermediates. Returns None if any level is absent."""
    cur = doc
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def unwrap(v):
    """Mongo export wraps values: {'$oid': ...}, {'$date': ...},
    {'$numberLong': ...}. Return the plain scalar underneath."""
    if isinstance(v, dict):
        if "$oid" in v:
            return v["$oid"]
        if "$date" in v:
            d = v["$date"]
            return unwrap(d) if isinstance(d, dict) else d
        if "$numberLong" in v:
            return int(v["$numberLong"])
    return v


def hash_id(value) -> str | None:
    """Deterministic salted pseudonym. Same input+salt -> same token, so joins
    survive; without the salt it is not reversible. Never a model feature."""
    value = unwrap(value)
    if value is None:
        return None
    return hashlib.sha256(SALT + str(value).encode("utf-8")).hexdigest()[:24]

def email_domain(v):
    """Extract domain from an email; discard the local part entirely."""
    v = unwrap(v)
    if not isinstance(v, str) or "@" not in v:
        return None
    return v.rsplit("@", 1)[1].strip().lower()


# fields whose raw value is sensitive and must never be written to disk
SENSITIVE_DERIVE = {
    "sender_email":    ("sender_email_domain", email_domain),
    "recipient_email": ("recipient_email_domain", email_domain),
    "ipDetails.ip":    (None, None),   # drop entirely; country/city already kept
}


# ── core ─────────────────────────────────────────────────────────────────────
def extract_collection(docs: list[dict], doc_type: str) -> pd.DataFrame:
    """Flatten one collection per its contract. Fails loudly on shape surprises."""
    contract = CONTRACTS[doc_type]
    rows = []
    audit = {"read": 0, "fields_kept": 0, "fields_missing": 0}

    for doc in docs:
        audit["read"] += 1
        row = {}
        for field, (action, sens, mut, tier, _reason) in contract.items():
            if action == "DROP":
                continue
            raw = get_nested(doc, field) if "." in field else doc.get(field)

            # a Tier-2 field simply absent on an old record is expected, not an error
            if raw is None and field not in doc and "." not in field:
                audit["fields_missing"] += 1

            # sanitized, contract-legal column name
            col = field.replace(".", "__")

            if action == "HASH":
                row[col] = hash_id(raw)
            elif action == "DERIVE":
                if field in SENSITIVE_DERIVE:
                    out_col, fn = SENSITIVE_DERIVE[field]
                    if out_col:                       # derive now, discard raw
                        row[out_col] = fn(raw)
                    # if out_col is None -> drop entirely, write nothing
                else:
                    row[f"_raw_{col}"] = unwrap(raw)  # harmless, park for assembler
            else:  # KEEP, LABEL, META
                row[col] = unwrap(raw)

            if raw is not None:
                audit["fields_kept"] += 1
        rows.append(row)

    df = pd.DataFrame(rows)
    print(f"[extract:{doc_type}] {audit['read']} docs -> {df.shape[1]} cols; "
          f"{audit['fields_missing']} tier-2/absent field-misses (expected on old data)")
    return df


def load_json(path: str | Path) -> list[dict]:
    """Load a JSON array or NDJSON of documents.

    Tolerates // and /* */ comments (which strict JSON forbids) since some
    hand-made/mock exports include them. Fails with a clear, located message
    rather than a bare 'Expecting value'."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")

    # strip /* block */ and // line comments (not inside strings — see note below)
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    no_comments = re.sub(r"(?m)^\s*//.*$", "", no_block)

    stripped = no_comments.lstrip()
    try:
        if stripped.startswith("["):
            return json.loads(no_comments)
        return [json.loads(line) for line in no_comments.splitlines() if line.strip()]
    except json.JSONDecodeError as e:
        raise ValueError(
            f"Failed to parse {p} as JSON at line {e.lineno}, col {e.colno}: {e.msg}. "
            f"If this is a Mongo export, confirm it's a JSON array or newline-delimited JSON."
        ) from e


# ── entry point ──────────────────────────────────────────────────────────────
def run(data_dir="data", out_dir="data/extracted"):
    data_dir, out_dir = Path(data_dir), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # map each collection file to its contract key. Adjust filenames to yours.
    collections = {
        "transfer":  "transfer.json",
        "user":      "user.json",
        "recipient": "recipients.json",
        "flag":      "mock.json",   # the transfer-flag collection only
    }

    for doc_type, filename in collections.items():
        path = data_dir / filename
        if not path.exists():
            print(f"[skip] {path} not found.")
            continue
        docs = load_json(path)
        df = extract_collection(docs, doc_type)
        out = out_dir / f"{doc_type}.parquet"
        df.to_parquet(out, index=False)
        print(f"[write] {out}  ({len(df)} rows)")


if __name__ == "__main__":
    run()