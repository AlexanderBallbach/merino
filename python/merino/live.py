"""Live tier of presence (SPEC 4.8, 9): opt-in sharing of a road-level position by a signed-in person.

The town tier (store.Server.presence) stays as it is: anonymous, a 5 km cell, mutual. This tier is separate and asks
more of the sender, so it promises less to them and keeps less about them:

  - only a realm with `presence_live` accepts it;
  - the host (the app's own server) authenticates the account and passes an opaque `ident` and a display name;
    Merino knows nothing about accounts, and does not need to (SPEC 1: the host owns identity);
  - a point must already sit on the `block` grid (100 m); a heading is a multiple of 10 degrees, a speed a multiple
    of 5 mph, both optional. The device never sends its fix;
  - "hidden" without a county is the same as stop: the point is deleted at once. "hidden" with a county keeps only
    the name and that county text, which the person chose to show;
  - memory only, latest entry per ident, gone LIVE_TTL_S after its last update, keyed by HMAC under a process
    secret that is never written. No history, no table, no log line. A restart forgets everyone.

Device-side hiding near saved places (secret zones, grid snap, per-trip buffer) is in the client and never reaches
the server; nothing here can tell a hide from a stop except the county the person chose to show.
"""
import hashlib
import hmac
import os
import re
import threading
import time

from . import geo
from .envelope import Reject
from .ratelimit import Limiter

LIVE_TTL_S = 15 * 60
LIVE_LEVEL = geo.LEVELS["block"]
LIVE_LIST_MAX = 500
LIVE_HELD_MAX = 20_000      # entries held at once; a flood of accounts is refused rather than allowed to eat memory
POINT_EVERY_S = 15          # one point per ident per this many seconds (the phone sends every 30 s while moving)
NAME_MAX = 40
TAG_MAX = 16
COUNTY_MAX = 48
MPH_MAX = 200
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def _text(v, n, what):
    if not isinstance(v, str):
        raise Reject("live", what)
    v = " ".join(_CTRL.sub("", v).split())
    if not 1 <= len(v) <= n:
        raise Reject("live", what)
    return v


def _tag(v):
    """The host's opaque handle for one person (so a reader can hide them), never an account number: 4-16 of [0-9a-z]."""
    if v is None:
        return None
    if not isinstance(v, str) or not re.fullmatch(r"[0-9a-z]{4,%d}" % TAG_MAX, v):
        raise Reject("live", "tag")
    return v


def _step(v, step, hi, what):
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= hi or v % step:
        raise Reject("live", what)
    return v


class Live:
    def __init__(self, realms, clock=time.time):
        """realms: {name: policy.Realm}. Only realms with presence_live take part."""
        self.realms, self.clock = realms, clock
        self._lock = threading.Lock()
        self._secret = os.urandom(32)
        self._held = {}            # key -> (realm, name, kind "p"|"c", data, at, tag)
        self._limiter = Limiter(clock)

    def _key(self, realm, ident):
        r = self.realms.get(realm)
        if r is None or not getattr(r, "presence_live", False):
            raise Reject("live", "realm")
        if not isinstance(ident, str) or not 1 <= len(ident) <= 128:
            raise Reject("live", "ident")
        return hmac.new(self._secret, ("%s:%s" % (realm, ident)).encode(), hashlib.sha256).digest()[:16]

    def _put(self, k, entry):
        with self._lock:
            self._sweep()
            if k not in self._held and len(self._held) >= LIVE_HELD_MAX:
                raise Reject("live", "full")
            self._held[k] = entry

    def _sweep(self):
        now = self.clock()
        for k in [k for k, e in self._held.items() if e[4] + LIVE_TTL_S < now]:
            del self._held[k]

    def point(self, realm, ident, name, lat_e6, lon_e6, hdg=None, mph=None, tag=None):
        """Share a block-snapped point. Returns it. Rejects anything not already reduced on the device.
        tag: optional opaque handle from the host, listed with the point so readers can hide this person."""
        k = self._key(realm, ident)
        name = _text(name, NAME_MAX, "name")
        tag = _tag(tag)
        if not geo.valid(lat_e6, lon_e6) or not geo.on_grid(lat_e6, lon_e6, LIVE_LEVEL):
            raise Reject("live", "send a block cell centre")
        hdg = _step(hdg, 10, 350, "hdg")
        mph = _step(mph, 5, MPH_MAX, "mph")
        if self._limiter.hit("live:%s:%s" % (realm, ident), 1, POINT_EVERY_S):
            raise Reject("rate")
        self._put(k, (realm, name, "p", (lat_e6, lon_e6, hdg, mph), self.clock(), tag))
        return lat_e6, lon_e6

    def hide(self, realm, ident, name, county=None, tag=None):
        """In a hidden zone. With no county this is stop. With one, only the name and that county are shown."""
        if county is None:
            return self.stop(realm, ident)
        k = self._key(realm, ident)
        self._put(k, (realm, _text(name, NAME_MAX, "name"), "c", _text(county, COUNTY_MAX, "county"), self.clock(), _tag(tag)))

    def stop(self, realm, ident):
        """Stop, sign-out, session end: forget at once. Never rate limited, so hiding always works."""
        k = self._key(realm, ident)
        with self._lock:
            self._held.pop(k, None)

    def list(self, realm, ident=None, limit=LIVE_LIST_MAX):
        """Who is sharing now, newest first, the caller left out:
        {"points": [[name, lat_e6, lon_e6, hdg, mph, age_s, tag]], "county": [[name, county, age_s, tag]]}
        (tag is the host's opaque handle, or null when the host gave none).
        The host decides who may call this (SPEC: signed-in people only)."""
        me = self._key(realm, ident) if ident is not None else self._key(realm, "\0none")
        now = self.clock()
        with self._lock:
            self._sweep()
            rows = sorted(((e[4], e) for k, e in self._held.items() if e[0] == realm and k != me),
                          key=lambda x: -x[0])[:max(0, min(int(limit), LIVE_LIST_MAX))]
        pts, cty = [], []
        for at, (_, name, kind, data, _, tag) in rows:
            age = int(now - at)
            if kind == "p":
                pts.append([name, data[0], data[1], data[2], data[3], age, tag])
            else:
                cty.append([name, data, age, tag])
        return {"points": pts, "county": cty}

    def count(self, realm):
        with self._lock:
            self._sweep()
            return sum(1 for e in self._held.values() if e[0] == realm)
