"""
schema_contract.py  —  the single source of truth for the fraud-data pipeline.

DECLARATIVE ONLY. No data is read or transformed here. The extractor and feature
assembler import these tables and act on them. Runs entirely on my side.

Every field across the four document types is classified on four axes:

  action  : KEEP    -> becomes a feature (possibly transformed)
            DERIVE  -> not used raw; feeds a computed feature (see derivations.py)
            HASH    -> pseudonymized join key; never a feature, never reversible
            LABEL   -> used to build the target, then discarded
            META    -> kept for pipeline logic (timestamps), never a model input
            DROP    -> excluded. Reason recorded for audit.

  sensitivity : SENSITIVE (PII/secret; must never reach output, even hashed as-is)
                INTERNAL  (safe to use)

  mutability  : IMMUTABLE  -> written once at creation; safe for ALL records
                STATIC     -> set-once in practice (e.g. creation dates); safe for all
                MUTABLE    -> changes over time; only safe on FUTURE snapshotted records
                NA         -> not applicable (labels, drops)

  tier    : 1 -> available for every historical record
            2 -> requires the transfer-time snapshot IT is adding (future records);
                 included conditionally when present, skipped when absent.

The DROP entries carry an explicit reason so the exclusion is self-documenting.
"""

# ─────────────────────────────────────────────────────────────────────────────
#  TRANSFER DOCUMENT  — the immutable core. Most Tier-1 signal lives here.
# ─────────────────────────────────────────────────────────────────────────────
TRANSFER = {
    "_id":                  ("HASH",   "INTERNAL",  "IMMUTABLE", 1, "transaction id / label join key"),
    "user_id":              ("HASH",   "INTERNAL",  "IMMUTABLE", 1, "sender join key -> user._id"),
    "recipient_id":         ("HASH",   "INTERNAL",  "IMMUTABLE", 1, "recipient join key -> recipient._id"),

    # amounts — two jobs, two fields
    "send_amount":          ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "FEATURE: attempted amount, known at score time"),
    "amount_paid":          ("META",   "INTERNAL",  "IMMUTABLE", 1, "COST-MODEL ONLY: realized loss; NOT a feature (unknown at score time)"),
    "transfer_fee":         ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "fee"),
    "rate":                 ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "FX rate"),
    "sending_currency":     ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "categorical"),
    "receiving_currency":   ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "categorical"),
    "equivalent_send_amount":("DROP",  "INTERNAL",  "IMMUTABLE", 1, "redundant with send_amount+rate"),
    "receive_amount":       ("DROP",   "INTERNAL",  "IMMUTABLE", 1, "post-conversion, redundant"),
    "discount":             ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "rarely nonzero; low signal but cheap"),

    # corridor & channel — high signal
    "sending_from":         ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "origin country (US/CA/UK)"),
    "sending_to":           ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "destination (always African)"),
    "delivery_method":      ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "payout channel"),
    "recipient_acct_type":  ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "categorical"),
    "recipient_network":    ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "e.g. mtn"),
    "payment_method":       ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "funding channel"),
    "paymentProvider":      ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "e.g. truelayer"),
    "source":               ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "app/web/mobile"),
    "description_code":      ("KEEP",  "INTERNAL",  "IMMUTABLE", 1, "purpose-of-transfer categorical"),
    "description":          ("DROP",   "SENSITIVE", "IMMUTABLE", 1, "free text; use description_code instead"),

    # recipient-change signals
    "is_recipient_changed": ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "last-minute swap signal"),
    "previous_recipient":   ("DERIVE", "INTERNAL",  "IMMUTABLE", 1, "count of prior recipients -> feature"),

    # IP / device intelligence — keep derived, drop raw
    "ipDetails.ip":              ("DERIVE", "SENSITIVE", "IMMUTABLE", 1, "raw IP -> geo/mismatch features only"),
    "ipDetails.security.vpn":    ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "strong signal"),
    "ipDetails.security.proxy":  ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "strong signal"),
    "ipDetails.security.tor":    ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "strong signal"),
    "ipDetails.security.relay":  ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "strong signal"),
    "ipDetails.location.country_code": ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "IP country categorical"),
    "ipDetails.location.city":         ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "IP city categorical (freq-encode)"),
    "ipDetails.location.country":      ("DERIVE", "INTERNAL",  "IMMUTABLE", 1, "-> IP-vs-corridor mismatch flag"),
    "ipDetails.location.latitude":     ("DROP",   "SENSITIVE", "IMMUTABLE", 1, "precise geo; unnecessary over city"),
    "ipDetails.location.longitude":    ("DROP",   "SENSITIVE", "IMMUTABLE", 1, "precise geo"),
    "ipDetails.network.autonomous_system_number": ("KEEP", "INTERNAL", "IMMUTABLE", 1, "ASN; hosting ASNs correlate w/ fraud"),

    # 3DS
    "verifiedStatus3Ds":    ("KEEP",   "INTERNAL",  "IMMUTABLE", 1, "pass/fail/unknown"),
    "isEnabled3Ds":         ("DERIVE", "INTERNAL",  "IMMUTABLE", 1, "null-ness -> '3ds_reported' flag"),

    # timestamp
    "date":                 ("META",   "INTERNAL",  "IMMUTABLE", 1, "point-in-time anchor for ordering & features"),

    # ── explicit drops (leakage / plumbing / secrets) ──
    "status":               ("DROP", "INTERNAL",  "MUTABLE", 0, "LEAKAGE: recipient-received, post-score"),
    "payment_status":       ("DROP", "INTERNAL",  "MUTABLE", 0, "LEAKAGE: sender-paid, post-score"),
    "flag_status":          ("DROP", "INTERNAL",  "MUTABLE", 0, "LEAKAGE: shadow of the label"),
    "retry":                ("DROP", "INTERNAL",  "MUTABLE", 0, "post-hoc lifecycle"),
    "paymentWebhooks":      ("DROP", "INTERNAL",  "MUTABLE", 0, "post-score settlement events"),
    "payoutWebhooks":       ("DROP", "INTERNAL",  "MUTABLE", 0, "post-score settlement events"),
    "sender_name":          ("DROP", "SENSITIVE", "NA", 0, "denormalized PII; use hashed user_id"),
    "sender_email":         ("DERIVE", "SENSITIVE", "IMMUTABLE", 1, "-> email domain only; local part + address discarded"),
    "sender_phone_number":  ("DROP", "SENSITIVE", "NA", 0, "PII"),
    "recipient_name":       ("DROP", "SENSITIVE", "NA", 0, "PII"),
    "recipient_phone_number":("DROP","SENSITIVE", "NA", 0, "PII"),
    "paymentLinkUrl":       ("DROP", "SENSITIVE", "NA", 0, "contains JWT"),
    "payout_callback_url":  ("DROP", "SENSITIVE", "NA", 0, "token"),
    "referral_redeemed":    ("DROP", "INTERNAL",  "MUTABLE", 0, "not known at score time"),
    "sourceOfFunds":        ("DROP", "INTERNAL",  "NA", 0, "unused per business"),
    "relationship":         ("DROP", "INTERNAL",  "NA", 0, "use recipient.relationship instead"),
    # ach_type, interchange_type, nmi3dsData, socketID, receipt_number, transaction_id,
    # account_id, resource_token, __v, pst_created_date -> implicit DROP (not listed = dropped)
}

# ─────────────────────────────────────────────────────────────────────────────
#  USER DOCUMENT — Tier 2 unless field is STATIC (create-once). MUTABLE = future only.
# ─────────────────────────────────────────────────────────────────────────────
USER = {
    "_id":                  ("HASH",   "INTERNAL",  "IMMUTABLE", 1, "join key"),
    "dateCreated":          ("DERIVE", "INTERNAL",  "STATIC",    1, "-> account age at txn (immutable, safe for all)"),
    "dob":                  ("DERIVE", "SENSITIVE", "STATIC",    1, "-> age bucket (dob immutable, safe)"),
    "isBusinessAccount":    ("KEEP",   "INTERNAL",  "STATIC",    1, "set at creation, stable"),
    "signup_country":       ("KEEP",   "INTERNAL",  "STATIC",    1, "IP-derived at signup, immutable"),
    "occupation":           ("KEEP",   "INTERNAL",  "STATIC",    1, "set at onboarding; treat as stable"),

    # MUTABLE — Tier 2, future snapshotted records only
    "threshold_level_no":   ("KEEP",   "INTERNAL",  "MUTABLE", 2, "account level 1-4; strong signal, but changes"),
    "threshold_level":      ("DERIVE", "INTERNAL",  "MUTABLE", 2, "with remainingBalance -> limit utilization"),
    "remainingBalance":     ("DERIVE", "INTERNAL",  "MUTABLE", 2, "-> limit utilization; daily-updated"),
    "country":              ("KEEP",   "INTERNAL",  "MUTABLE", 2, "currently-selected country"),
    "phone_carrier_type":   ("KEEP",   "INTERNAL",  "MUTABLE", 2, "voip signal"),
    "is_phone_verified":    ("KEEP",   "INTERNAL",  "MUTABLE", 2, "verification state"),
    "isVerified":           ("KEEP",   "INTERNAL",  "MUTABLE", 2, "lvl-2 ID verification"),
    "proof_of_funds_verification_status": ("KEEP", "INTERNAL", "MUTABLE", 2, "approved/pending/denied"),
    "addressChangeCounter": ("KEEP",   "INTERNAL",  "MUTABLE", 2, "address churn"),
    "cardDeletionCounter":  ("KEEP",   "INTERNAL",  "MUTABLE", 2, "card churn; fraud signal"),
    "isDocumentExpired":    ("KEEP",   "INTERNAL",  "MUTABLE", 2, "id expiry"),
    "billing_address":      ("DERIVE", "SENSITIVE", "MUTABLE", 2, "-> billing/account country match flag"),

    # ── drops ──
    "ssn":                  ("DROP", "SENSITIVE", "NA", 0, "NEVER"),
    "password":             ("DROP", "SENSITIVE", "NA", 0, "secret hash"),
    "pin":                  ("DROP", "SENSITIVE", "NA", 0, "secret hash"),
    "passwordResetToken":   ("DROP", "SENSITIVE", "NA", 0, "secret"),
    "plaid_income_user_token":  ("DROP", "SENSITIVE", "NA", 0, "token"),
    "plaid_asset_report_token": ("DROP", "SENSITIVE", "NA", 0, "token"),
    "email":                ("DROP", "SENSITIVE", "NA", 0, "PII (domain-only could be added later if desired)"),
    "full_name":            ("DROP", "SENSITIVE", "NA", 0, "PII"),
    "state_id_num":         ("DROP", "SENSITIVE", "NA", 0, "ID number"),
    "flag_status":          ("DROP", "INTERNAL",  "MUTABLE", 0, "LEAKAGE: user-flag shadow"),
    "date_flagged":         ("DROP", "INTERNAL",  "MUTABLE", 0, "LEAKAGE"),
    "isMonitored":          ("DROP", "INTERNAL",  "MUTABLE", 0, "LEAKAGE"),
    "flag_exempt":          ("DROP", "INTERNAL",  "MUTABLE", 0, "LEAKAGE: staff-set"),
    "avs_exempt":           ("DROP", "INTERNAL",  "MUTABLE", 0, "LEAKAGE: staff-set"),
    "aml_ctf_status":       ("DROP", "INTERNAL",  "MUTABLE", 0, "deprecated per business"),
    "accountVerified":      ("DROP", "INTERNAL",  "MUTABLE", 0, "redundant"),
    "emailVerified":        ("DROP", "INTERNAL",  "MUTABLE", 0, "auto-true, deprecated"),
    # all threshold_* variants except level_no/level, and the app-state flags -> implicit DROP
}

# ─────────────────────────────────────────────────────────────────────────────
#  RECIPIENT DOCUMENT — date_created is STATIC (Tier 1); rest mostly Tier 2.
# ─────────────────────────────────────────────────────────────────────────────
RECIPIENT = {
    "_id":                  ("HASH",   "INTERNAL",  "IMMUTABLE", 1, "join key -> transfer.recipient_id"),
    "user_id":              ("HASH",   "INTERNAL",  "IMMUTABLE", 1, "owning user"),
    "date_created":         ("DERIVE", "INTERNAL",  "STATIC",    1, "-> recipient age at txn (immutable, high signal)"),
    "country":              ("KEEP",   "INTERNAL",  "STATIC",    1, "recipient country, stable"),
    "account_type":         ("KEEP",   "INTERNAL",  "STATIC",    1, "bank/mobile_money"),
    "bank_name":            ("KEEP",   "INTERNAL",  "STATIC",    1, "frequency-encode; rarity signal"),
    "relationship":         ("KEEP",   "INTERNAL",  "MUTABLE", 2, "sender-stated relationship (controlled vocab)"),
    "payoutPartner":        ("KEEP",   "INTERNAL",  "STATIC",    1, "e.g. omnex"),
    "status":               ("KEEP",   "INTERNAL",  "MUTABLE", 2, "active/inactive"),

    # ── drops ──
    "recipient_id":         ("DROP", "INTERNAL",  "NA", 0, "RCPT- string; customer-facing redundant"),
    "account_number":       ("DROP", "SENSITIVE", "NA", 0, "PII"),
    "phone_number":         ("DROP", "SENSITIVE", "NA", 0, "PII"),
    "name":                 ("DROP", "SENSITIVE", "NA", 0, "PII"),
    "recipient_email":      ("DERIVE", "SENSITIVE", "STATIC", 1, "-> email domain only; local part + address discarded"),
    "flag_status":          ("DROP", "INTERNAL",  "MUTABLE", 0, "LEAKAGE: recipient-flag shadow"),
}

# ─────────────────────────────────────────────────────────────────────────────
#  FLAG DOCUMENTS — label + metadata only, everything else discarded.
# ─────────────────────────────────────────────────────────────────────────────
FLAG = {
    "transfer":  ("LABEL", "INTERNAL", "IMMUTABLE", 1, "join to transfer._id"),
    "action":    ("LABEL", "INTERNAL", "IMMUTABLE", 1, "flag/unflag -> latest-by-date wins"),
    "date":      ("META",  "INTERNAL", "IMMUTABLE", 1, "orders the flag history; latest event = verdict"),
    "admin":     ("DROP",  "INTERNAL", "NA", 0, "LEAKAGE: system-vs-staff distinction, post-hoc"),
    "reason":    ("DROP",  "SENSITIVE","NA", 0, "free text"),
    "user":      ("DROP",  "INTERNAL", "NA", 0, "not needed for transfer labels"),
    "recipient": ("DROP",  "INTERNAL", "NA", 0, "not a transfer flag"),
    "isActive":  ("DROP",  "INTERNAL", "NA", 0, "does nothing per business"),
}

CONTRACTS = {"transfer": TRANSFER, "user": USER, "recipient": RECIPIENT, "flag": FLAG}