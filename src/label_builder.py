# label_builder.py — Phase C: derive per-transaction labels from flag history.
#
# Label semantics (per confirmed business logic):
#   Flag documents are APPEND-ONLY. A transfer may have many flag events over
#   time (flag -> unflag -> re-flag). The LATEST event by date is the verdict.
#
#     latest action == "flag"    -> 1  confirmed fraud (reviewed, upheld)
#     latest action == "unflag"  -> 0  confirmed legitimate (reviewed, cleared)
#     no flag document at all    -> 0  ASSUMED legitimate (never caught by rules)
#
# The third bucket is marked distinctly, NOT merged with confirmed-legit, because
# it contains the fraud the rules engine never caught. Keeping it separate lets
# the model layer weight it, exclude it, or overwrite it when the confirmed-fraud
# dataset arrives.
#
# Everything else from the flag docs is discarded (admin = leakage, reason = free
# text). Only the verdict and its timestamp survive.

from pathlib import Path
from collections import Counter
import pandas as pd


LABEL_SOURCES = {
    1: "confirmed_fraud_upheld",
    0: "confirmed_legit_reviewed",
    -1: "assumed_legit_never_flagged",   # label value is 0; -1 marks provenance
}


def build_labels(flags_df: pd.DataFrame, transfers_df: pd.DataFrame) -> pd.DataFrame:
    """Returns one row per transfer: _id, label, label_source, verdict_date.

    flags_df    : extracted transfer-flag table (_id, transfer, action, date)
    transfers_df: extracted transfer table (needs _id at minimum)
    """
    audit = Counter()

    # ── validate the flag collection is what we think it is ──────────────────
    if "transfer" not in flags_df.columns:
        raise ValueError("Flag table has no 'transfer' column — is this the "
                         "transfer-flag collection, or did user/recipient flags "
                         "get mixed in?")

    missing_ref = flags_df["transfer"].isna().sum()
    if missing_ref:
        raise ValueError(
            f"{missing_ref} flag docs have a null 'transfer'. The transfer-flag "
            f"collection should reference a transfer on every row — user- and "
            f"recipient-flags belong in their own collections. Investigate before "
            f"proceeding; these would silently corrupt labels."
        )

    unexpected = set(flags_df["action"].dropna().unique()) - {"flag", "unflag"}
    if unexpected:
        raise ValueError(f"Unexpected action values in flag docs: {unexpected}. "
                         f"Expected only 'flag' / 'unflag'.")

    # ── resolve history: latest event per transfer wins ─────────────────────
    f = flags_df.dropna(subset=["action"]).copy()
    f["date"] = pd.to_datetime(f["date"], errors="coerce", utc=True)

    undated = f["date"].isna().sum()
    if undated:
        raise ValueError(f"{undated} flag docs have an unparseable date. Cannot "
                         f"order the history without valid timestamps.")

    # count how many transfers actually have multi-event histories (worth knowing)
    hist_sizes = f.groupby("transfer").size()
    audit["transfers_with_flag_history"] = len(hist_sizes)
    audit["transfers_with_multiple_events"] = int((hist_sizes > 1).sum())

    latest = (f.sort_values("date")
                .groupby("transfer", as_index=False)
                .last()[["transfer", "action", "date"]])

    latest["label"] = (latest["action"] == "flag").astype(int)
    latest["label_source"] = latest["label"].map(
        {1: LABEL_SOURCES[1], 0: LABEL_SOURCES[0]})
    latest = latest.rename(columns={"transfer": "_id", "date": "verdict_date"})

    audit["confirmed_fraud"] = int((latest["label"] == 1).sum())
    audit["confirmed_legit"] = int((latest["label"] == 0).sum())

    # ── join onto the full transfer population ──────────────────────────────
    out = transfers_df[["_id"]].merge(
        latest[["_id", "label", "label_source", "verdict_date"]],
        on="_id", how="left")

    never_flagged = out["label"].isna()
    audit["assumed_legit_never_flagged"] = int(never_flagged.sum())

    out.loc[never_flagged, "label"] = 0
    out.loc[never_flagged, "label_source"] = LABEL_SOURCES[-1]
    out["label"] = out["label"].astype(int)

    # ── orphan check: flags pointing at transfers we don't have ─────────────
    orphans = set(latest["_id"]) - set(transfers_df["_id"])
    if orphans:
        print(f"[WARN] {len(orphans)} flag docs reference transfers absent from "
              f"the transfer table. These labels are unused. Possible causes: "
              f"partial export, or deleted transfers.")

    # ── report ──────────────────────────────────────────────────────────────
    total = len(out)
    print("\n[label audit]")
    for k, v in audit.items():
        print(f"   {k}: {v:,}")
    print(f"   total transfers: {total:,}")
    if total:
        fraud_rate = out["label"].mean()
        conf = (out["label_source"] != LABEL_SOURCES[-1]).mean()
        print(f"   fraud rate (as labeled): {fraud_rate*100:.3f}%")
        print(f"   coverage: {conf*100:.1f}% of transfers have a REVIEWED verdict; "
              f"{(1-conf)*100:.1f}% are assumed-legit")

    return out


def run(extracted_dir="data/extracted", out_dir="data/extracted"):
    extracted_dir, out_dir = Path(extracted_dir), Path(out_dir)
    flags = pd.read_parquet(extracted_dir / "flag.parquet")
    transfers = pd.read_parquet(extracted_dir / "transfer.parquet")

    labels = build_labels(flags, transfers)
    out = out_dir / "labels.parquet"
    labels.to_parquet(out, index=False)
    print(f"\n[write] {out}  ({len(labels):,} rows)")
    return labels


if __name__ == "__main__":
    run()