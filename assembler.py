# assembler.py — Phase D: build the final training table.
#
# Joins transfers + user + recipient + labels, derives features, and computes
# point-in-time behavioral aggregates.
#
# THE CARDINAL RULE: every feature for a transaction at time T must be computable
# using ONLY information available at time T. Aggregates are computed on a
# strictly-earlier basis (shifted), never including the current row.

from pathlib import Path
import numpy as np
import pandas as pd


# ── derivations from parked _raw_ values ─────────────────────────────────────
def derive_transfer_features(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()

    # previous_recipient is an array -> how many prior recipients on this transfer
    if "_raw_previous_recipient" in out.columns:
        out["n_previous_recipients"] = out["_raw_previous_recipient"].apply(
            lambda v: len(v) if isinstance(v, (list, np.ndarray)) else 0)

    # 3DS: null means the partner never reported it — that nullness is informative
    if "_raw_isEnabled3Ds" in out.columns:
        out["threeds_reported"] = out["_raw_isEnabled3Ds"].notna().astype(int)

    # IP country vs. declared sending country -> mismatch flag
    if "_raw_ipDetails__location__country" in out.columns:
        ip_country = out["_raw_ipDetails__location__country"].astype("string").str.strip().str.lower()
        declared   = out["sending_from"].astype("string").str.strip().str.lower()
        known = ip_country.notna() & declared.notna()
        # substring match handles "United Kingdom of Great Britain..." vs "United Kingdom"
        out["ip_country_mismatch"] = np.where(
            known,
            ~(ip_country.fillna("") .str[:6] == declared.fillna("").str[:6]),
            np.nan).astype(float)

    return out.drop(columns=[c for c in out.columns if c.startswith("_raw_")])


def derive_time_features(df: pd.DataFrame, time_col="date") -> pd.DataFrame:
    out = df.copy()
    t = pd.to_datetime(out[time_col], errors="coerce", utc=True)
    out["hour"] = t.dt.hour.astype("Int16")
    out["weekday"] = t.dt.dayofweek.astype("Int16")
    out["_t"] = t                      # canonical timestamp for ordering
    return out


# ── point-in-time behavioural aggregates ─────────────────────────────────────
def add_velocity_features(df: pd.DataFrame, key="user_id",
                          windows=(1, 24, 168)) -> pd.DataFrame:
    """Rolling counts/sums over prior transactions for the same key.

    Strictly backward-looking: uses closed='left' so the CURRENT row is never
    included in its own aggregate. This is the single most important guard
    against leakage in the whole pipeline."""
    out = df.sort_values("_t").copy()

    for hours in windows:
        cnt_col, sum_col = f"{key}_txn_{hours}h", f"{key}_amt_{hours}h"
        counts, sums = [], []
        for _, grp in out.groupby(key, sort=False):
            g = grp.set_index("_t")
            r = g["send_amount"].rolling(f"{hours}h", closed="left")
            counts.append(r.count())
            sums.append(r.sum())
        out[cnt_col] = pd.concat(counts).reindex(out.set_index("_t").index).values
        out[sum_col] = pd.concat(sums).reindex(out.set_index("_t").index).values
        out[cnt_col] = out[cnt_col].fillna(0)
        out[sum_col] = out[sum_col].fillna(0.0)

    return out


def add_recipient_history(df: pd.DataFrame) -> pd.DataFrame:
    """Is this the first time this user has sent to this recipient?
    Computed cumulatively in time order, excluding the current row."""
    out = df.sort_values("_t").copy()
    pair = out["user_id"].astype(str) + "|" + out["recipient_id"].astype(str)
    out["prior_sends_to_recipient"] = pair.groupby(pair).cumcount()
    out["is_first_send_to_recipient"] = (out["prior_sends_to_recipient"] == 0).astype(int)
    return out


def add_account_ages(df: pd.DataFrame) -> pd.DataFrame:
    """Ages are safe on ALL records: creation dates are immutable, so
    (transaction time - creation time) is correct even from a current snapshot."""
    out = df.copy()
    for src, name in [("user__raw_dateCreated", "user_age_days"),
                      ("recipient__raw_date_created", "recipient_age_days")]:
        if src in out.columns:
            created = pd.to_datetime(out[src], errors="coerce", utc=True)
            out[name] = (out["_t"] - created).dt.total_seconds() / 86400
            # negative = recipient created after the transaction: data problem
            bad = (out[name] < 0).sum()
            if bad:
                print(f"[WARN] {bad} rows have negative {name} — check timestamps.")
    return out


# ── assembly ─────────────────────────────────────────────────────────────────
def assemble(extracted_dir="data/extracted") -> pd.DataFrame:
    d = Path(extracted_dir)
    tr = pd.read_parquet(d / "transfer.parquet")
    us = pd.read_parquet(d / "user.parquet")
    rc = pd.read_parquet(d / "recipient.parquet")
    lb = pd.read_parquet(d / "labels.parquet")

    # prefix user/recipient columns so joins don't collide
    us = us.add_prefix("user_").rename(columns={"user__id": "user_id"})
    rc = rc.add_prefix("recipient_").rename(columns={"recipient__id": "recipient_id"})

    df = (tr.merge(us, on="user_id", how="left")
            .merge(rc, on="recipient_id", how="left")
            .merge(lb[["_id", "label", "label_source"]], on="_id", how="left"))
    
    ucol = "user__raw_dateCreated"
    rcol = "recipient__raw_date_created"
    umatch = df[ucol].notna().mean()*100 if ucol in df.columns else float("nan")
    rmatch = df[rcol].notna().mean()*100 if rcol in df.columns else float("nan")
    print(f"[assemble] {len(df):,} transfers | "
          f"user match {umatch:.1f}% | recipient match {rmatch:.1f}%")

    df = derive_time_features(df)      # needs _t first
    df = add_account_ages(df)          # consumes the _raw_ creation dates
    df = derive_transfer_features(df)  # now safe to strip _raw_ columns
    df = add_velocity_features(df, key="user_id")
    df = add_recipient_history(df)

    # drop join keys and internals — the model must never see identities
    df = df.drop(columns=[c for c in ["_id", "user_id", "recipient_id", "_t",
                                      "user_user_id", "recipient_user_id"]
                          if c in df.columns])
    return df


def run(extracted_dir="data/extracted", out="data/training_set.parquet"):
    df = assemble(extracted_dir)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    print(f"[write] {out} — {df.shape[0]:,} rows × {df.shape[1]} cols")
    print(f"[label] fraud rate {df['label'].mean()*100:.3f}%")
    return df


if __name__ == "__main__":
    run()