"""Realm policies: what each app accepts. A realm is one app's namespace on a Merino server."""
from dataclasses import dataclass, field


def _str(v, n):
    return isinstance(v, str) and len(v) <= n


@dataclass
class Realm:
    name: str
    time_gran: int                         # minutes (SPEC 5)
    min_prec: dict                         # kind -> smallest allowed cell (m)
    body: object                           # callable(kind, body) -> None | error
    max_age_min: int = 7 * 24 * 60         # oldest observation accepted (offline queues)
    retention_days: int = 0                # 0 = keep until deleted
    media_max: int = 25 * 1024 * 1024
    media_per_item: int = 4
    # Per client address (an IPv6 /64 counts as one address). "change" = edits (supersede) and deletes, kept out of
    # "submit" so tidying your own reports never costs a new one.
    rate: dict = field(default_factory=lambda: {"submit": (30, 3600), "change": (60, 3600), "media": (60, 3600),
                                                "flag": (60, 3600), "disclose": (30, 3600),
                                                "presence": (240, 3600)})
    keep_path_time: bool = True
    media_days: dict = field(default_factory=dict)   # mime -> days the bytes are kept (the envelope keeps the hash)
    presence_live: bool = False            # live tier (live.py, SPEC 4.8): signed-in road-level sharing; off by default
    # SPEC 4.3a: flags and confirms count only when the realm's host attests that the fh stands for one of its
    # accounts (body "att"). Without a host key the realm refuses every mark (fail closed).
    marks_attested: bool = False
    presence_per_net: int = 0              # most live presence tokens one address may hold at once; 0 = no cap


# --- LiftCharge / Storm Spotter -------------------------------------------------
LC_TYPES = {"Tornado", "Funnel cloud", "Wall cloud", "Hail", "Damaging wind", "Flash flood", "Lightning",
            "Heavy rain", "Snow / ice", "Other", "Cool cloud"}


LC_MAX_TYPES = 5   # raised from 3 on 2026-12-14 (owner feedback: a supercell report is more than three things)


def lc_types(t):
    """'Tornado' or 'Tornado + Hail': 1..LC_MAX_TYPES distinct known types."""
    parts = str(t).split(" + ")
    return 1 <= len(parts) <= LC_MAX_TYPES and len(set(parts)) == len(parts) and all(x in LC_TYPES for x in parts)


# Optional structured sizes (added 2026-11-29, additive): hail in hundredths of an inch, wind in mph, and whether
# the wind was measured (true) or estimated (false). "magnitude" keeps the human text for older readers.
LC_SIZES = {"hail_in100": (1, 1000), "wind_mph": (1, 300)}
# What the spotter saw, when it was not where they stand (added 2026-12-03, PA-4b, additive): distance in whole miles
# and an 8-point bearing from the report's own point, which never moves. Both or neither.
LC_SEEN_DIRS = {"N", "NE", "E", "SE", "S", "SW", "W", "NW"}
LC_KEYS = {"type", "magnitude", "notes", "wind_meas", "seen_mi", "seen_dir", *LC_SIZES}


def lc_body(kind, b):
    if kind in ("delete", "flag", "confirm"):
        return None if b is None or (isinstance(b, dict) and set(b) <= {"fh", "scope", "att"}) else "body"
    if kind != "report" or not isinstance(b, dict):
        return "kind"
    if not set(b) <= LC_KEYS or not lc_types(b.get("type")):
        return "body.type"
    if not _str(b.get("magnitude", ""), 40) or not _str(b.get("notes", ""), 500):
        return "body.text"
    for k, (lo, hi) in LC_SIZES.items():
        v = b.get(k)
        if k in b and (isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi):
            return "body." + k
    if "wind_meas" in b and (not isinstance(b["wind_meas"], bool) or "wind_mph" not in b):
        return "body.wind_meas"
    if ("seen_mi" in b) != ("seen_dir" in b):
        return "body.seen"
    if "seen_mi" in b:
        v = b["seen_mi"]
        if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 20 or b["seen_dir"] not in LC_SEEN_DIRS:
            return "body.seen"
    return None


# Rates (2026-12-03): carriers put many phones behind one IPv4 address, and an outbreak is exactly when they all
# report at once, so the per-address ceiling sits far above one person's use. The tighter fences are per spotter
# account (sending needs one) and nginx's 20 a minute per address in front.
LC_RATE = {"submit": (240, 3600), "change": (240, 3600), "media": (480, 3600), "flag": (60, 3600),
           "disclose": (60, 3600), "presence": (2400, 3600)}   # a sharing phone sends 30 an hour

LIFTCHARGE = Realm("liftcharge", time_gran=5, body=lc_body, media_max=20_000_000,
                   media_days={"image/jpeg": 30, "image/png": 30, "video/mp4": 14},
                   min_prec={"report": 1, "path": 1, "polygon": 1},
                   retention_days=90, rate=LC_RATE, presence_live=True, marks_attested=True,
                   presence_per_net=12)   # phones behind one carrier address share it; one machine can't fill a map


# --- Aether Guild Atlas / Field Companion ----------------------------------------
AETHER_AUDIENCE = {"public", "community"}   # "private" never leaves the device under Merino


def ae_body(kind, b):
    if kind in ("delete", "flag", "confirm"):
        return None if b is None or (isinstance(b, dict) and set(b) <= {"fh", "scope", "att"}) else "body"
    if not isinstance(b, dict) or b.get("audience", "public") not in AETHER_AUDIENCE:
        return "body.audience"
    if kind == "report":
        if not set(b) <= {"category", "title", "description", "audience", "intensity", "duration_min", "witnesses"}:
            return "body.keys"
        if not (_str(b.get("category"), 64) and b["category"]) or not _str(b.get("title", ""), 200) \
                or not _str(b.get("description", ""), 10000):
            return "body.text"
        for k, hi in (("intensity", 10), ("duration_min", 100000), ("witnesses", 1000)):
            if k in b and not (isinstance(b[k], int) and 0 <= b[k] <= hi):
                return "body." + k
        return None
    if kind in ("path", "polygon"):
        if not set(b) <= {"name", "description", "category", "audience"}:
            return "body.keys"
        if not _str(b.get("name", ""), 200) or not _str(b.get("description", ""), 10000) or not _str(b.get("category", ""), 64):
            return "body.text"
        return None
    return "kind"


AETHER = Realm("aether", time_gran=15, body=ae_body,
               min_prec={"report": 1, "path": 1, "polygon": 1})   # exact or coarse is the user's choice

REALMS = {r.name: r for r in (LIFTCHARGE, AETHER)}
