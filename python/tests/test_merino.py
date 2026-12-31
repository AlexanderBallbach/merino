import hashlib
import io
import struct
import json
import os
import random
import tempfile
import threading
import unittest
import urllib.request

from merino import __main__ as cli
from merino import c14n, ed25519, envelope, geo, ledger, live, media, policy, store, timeq
from merino.envelope import Reject
from merino.ratelimit import Limiter, net_key

HOST = b"\7" * 32   # the realm host's mark-attestation seed in tests

NOW = 1_790_000_000  # a fixed clock (unix s)


class Clock:
    def __init__(self, t=NOW):
        self.t = t

    def __call__(self):
        return self.t


class C14n(unittest.TestCase):
    def test_canonical(self):
        self.assertEqual(c14n.encode({"b": [1, -2, True, None], "a": "x\"\\\né"}),
                         b'{"a":"x\\"\\\\\\u000a\xc3\xa9","b":[1,-2,true,null]}')

    def test_rejects(self):
        for bad in (1.5, {"A": 1}, {"a-b": 1}, 2 ** 53, {"x" * 33: 1}):
            with self.assertRaises(c14n.C14nError):
                c14n.encode(bad)


class Ed(unittest.TestCase):
    def test_rfc8032_1(self):
        sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk = ed25519.public_key(sk)
        self.assertEqual(pk.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = ed25519.sign(sk, b"")
        self.assertTrue(sig.hex().startswith("e5564300c360ac729086e2cc806e828a"))
        self.assertTrue(ed25519.verify(pk, b"", sig))
        self.assertFalse(ed25519.verify(pk, b"x", sig))
        self.assertFalse(ed25519.verify(pk, b"", sig[:63] + bytes([sig[63] ^ 1])))


class Geo(unittest.TestCase):
    def test_keyed(self):
        r = random.Random(7)
        k = bytes(range(32))
        dl = []
        for _ in range(4000):
            la, lo = r.randint(-80_000_000, 80_000_000), r.randint(-179_000_000, 179_000_000)
            for m in (100, 1000, 5000):
                a, b = geo.keyed_snap(la, lo, m, k)
                self.assertEqual((a, b), geo.keyed_snap(la, lo, m, k))           # same answer every time
                self.assertLess(abs(a - la), geo.lat_step(m))                   # within one cell
                if m == 1000:
                    dl.append(a - la)
        self.assertLess(abs(sum(dl) / len(dl)), geo.lat_step(1000) / 20)      # no one-way drift
        self.assertNotEqual(geo.keyed_snap(1, 1, 1000, k), geo.keyed_snap(1, 1, 1000, bytes(32)))
        g = geo.reduce_point(44985072, -93214144, 1000, key=k)
        self.assertEqual(g["mode"], "keyed")
        self.assertIsNone(geo.check_geo(g, 1000))
        self.assertEqual(geo.check_geo(dict(g, mode="x"), 1), "mode")
        self.assertNotIn("mode", geo.reduce_point(44985072, -93214144, 1, key=k))   # exact is exact
        self.assertIsNotNone(geo.reduce_path([(44985072 + 2000 * i, -93214144, 1_790_000_000_000 + 60_000 * i, 5) for i in range(5)],
                                             100, 15, trim_m=0, key=k))

    def test_snap_idempotent_random(self):
        r = random.Random(7)
        for _ in range(3000):
            m = r.choice(list(geo.LEVELS.values()))
            la, lo = r.randint(-90_000_000, 90_000_000), r.randint(-180_000_000, 180_000_000)
            a = geo.snap(la, lo, m)
            self.assertEqual(geo.snap(*a, m), a, (la, lo, m))
            self.assertTrue(geo.on_grid(*a, m))

    def test_known(self):
        self.assertEqual(geo.snap(44985072, -93214144, 1000), (44982372, -93209765))

    def test_same_cell_same_output(self):
        a = geo.snap(44985072, -93214144, 1000)
        self.assertEqual(geo.snap(44985072 + 300, -93214144 - 300, 1000), a)

    def test_zone_raises(self):
        zones = [{"lat": 44985000, "lon": -93214000, "radius_m": 200}]
        self.assertEqual(geo.reduce_point(44985100, -93214100, 1, zones)["prec"], 5000)
        self.assertEqual(geo.reduce_point(45985100, -93214100, 1, zones)["prec"], 1)

    def test_path(self):
        pts = [(44_980_000 + i * 900, -93_200_000, 1_700_000_000_000 + i * 20_000, 5) for i in range(60)]
        pts[10] = pts[10][:3] + (500,)   # bad accuracy, dropped
        g = geo.reduce_path(pts, 100, 15)
        self.assertIsNone(geo.check_geo(g, 100))
        first_lat = min(q[0] for q in g["p"])
        self.assertGreater(first_lat - 44_980_000, 2_000)   # ~300 m trimmed from the start
        self.assertEqual(g["p"][0][2], 0)
        self.assertEqual(g["t0"] % 15, 0)
        self.assertIsNone(geo.reduce_path(pts[:3], 100, 15))

    def test_path_zone(self):
        pts = [(44_980_000 + i * 900, -93_200_000, i * 20_000, 5) for i in range(60)]
        zone = [{"lat": 44_980_000 + 30 * 900, "lon": -93_200_000, "radius_m": 300}]
        g = geo.reduce_path(pts, 100, 15, zone)
        for q in g["p"]:
            self.assertGreater(geo.dist_m((q[0], q[1]), (zone[0]["lat"], zone[0]["lon"])), 240)

    def test_polygon(self):
        g = geo.reduce_polygon([(1000, 1000), (1001, 1001), (5_000_000, 0), (0, 5_000_000), (1000, 1000)], 100)
        self.assertEqual(len(g["p"]), 3)
        self.assertIsNone(geo.check_geo(g, 100))
        self.assertIsNone(geo.reduce_polygon([(0, 0), (1, 1), (2, 2)], 100))

    def test_check(self):
        self.assertEqual(geo.check_geo({"type": "point", "p": [44985072, -93214144], "prec": 1000}, 1), "off_grid")
        self.assertEqual(geo.check_geo({"type": "point", "p": [0, 0], "prec": 100}, 1000), "precision")


class Media(unittest.TestCase):
    def test_jpeg_png(self):
        from PIL import Image
        from PIL.PngImagePlugin import PngInfo
        im = Image.new("RGB", (32, 24), (9, 90, 200))
        ex = Image.Exif()
        ex[0x0110] = "SECRET-MODEL"
        b = io.BytesIO()
        im.save(b, "JPEG", exif=ex.tobytes(), comment=b"SECRET-COM")
        j = b.getvalue()
        c = media.jpeg_clean(j)
        self.assertFalse(media.jpeg_is_clean(j))
        self.assertTrue(media.jpeg_is_clean(c))
        self.assertNotIn(b"SECRET", c)
        Image.open(io.BytesIO(c)).load()
        info = PngInfo()
        info.add_text("where", "SECRET")
        b = io.BytesIO()
        im.save(b, "PNG", pnginfo=info)
        mime, c = media.clean(b.getvalue())
        self.assertEqual(mime, "image/png")
        self.assertNotIn(b"SECRET", c)
        self.assertTrue(media.is_clean(c, mime))
        for data, kind in ((media.jpeg_clean(j), "image/jpeg"), (c, "image/png")):
            self.assertFalse(media.is_clean(data + b"hidden", kind))

    def test_mp4_uuid_box(self):
        box = lambda t, p: struct.pack(">I4s", 8 + len(p), t) + p
        v = box(b"ftyp", b"isom0000") + box(b"moov", b"") + box(b"uuid", b"X" * 16 + b"SECRET")
        self.assertFalse(media.is_clean(v, "video/mp4"))
        self.assertNotIn(b"SECRET", media.mp4_clean(v))


def make_jpeg(color=(1, 2, 3)):
    from PIL import Image
    b = io.BytesIO()
    Image.new("RGB", (16, 16), color).save(b, "JPEG")
    return media.jpeg_clean(b.getvalue())


class ServerBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = Clock()
        self.srv = store.Server(os.path.join(self.tmp.name, "m.db"), policy.REALMS,
                                {"liftcharge": b"\1" * 32, "aether": b"\2" * 32},
                                os.path.join(self.tmp.name, "media"), clock=self.clock,
                                mark_keys={"liftcharge": ed25519.public_key(HOST)})
        self.t = timeq.coarsen(timeq.minute(NOW), 5)

    def mark(self, h, who, kind="flag", realm="liftcharge", att=True, host=None):
        """A mark as the app sends it: fh from the host (one per account), att signed by the host."""
        fh = hashlib.sha256(who + h.encode()).hexdigest()
        body = {"fh": fh}
        if att:
            body["att"] = envelope.mark_att(host or HOST, realm, kind, h, fh)
        return self.srv.submit(envelope.build(realm, kind, os.urandom(32), self.t, body=body, ref=h))

    def tearDown(self):
        self.srv.c.close()
        self.tmp.cleanup()

    def report(self, seed=None, media_=(), ref=None, typ="Hail", t=None, at=(44985072, -93214144), m=1000, key=None):
        seed = seed or os.urandom(32)
        g = geo.reduce_point(at[0], at[1], m, key=key)
        return seed, envelope.build("liftcharge", "report", seed, self.t if t is None else t, g,
                                    {"type": typ, "magnitude": "1.00 in", "notes": ""}, media_, ref)


class Server(ServerBase):
    def test_submit_query_receipt_chain(self):
        _, w = self.report()
        out = self.srv.submit(w, "1.2.3.4")
        self.assertFalse(out["duplicate"])
        self.assertTrue(ledger.verify_receipt(self.srv.pub("liftcharge"), out["receipt"]))
        self.assertEqual(self.srv.submit(w)["receipt"], out["receipt"])  # retry is idempotent
        items = self.srv.query("liftcharge", (44_000_000, -94_000_000, 46_000_000, -93_000_000))
        self.assertEqual([i["hash"] for i in items], [out["hash"]])
        self.assertEqual(self.srv.query("liftcharge", (0, 0, 1, 1)), [])
        for _ in range(3):
            self.srv.submit(self.report()[1])
        rows = self.srv.ledger("liftcharge")
        self.assertTrue(ledger.verify_chain(self.srv.pub("liftcharge"), rows, prev=ledger.ZERO))
        rows[1]["entry"]["subject"] = "0" * 64
        self.assertFalse(ledger.verify_chain(self.srv.pub("liftcharge"), rows))

    def test_rejections(self):
        seed, w = self.report()
        bad = json.loads(json.dumps(w))
        bad["env"]["body"]["notes"] = "edited"
        self.assertRaisesRegex(Reject, "signature", self.srv.submit, bad)
        cases = [
            ("time", envelope.build("liftcharge", "report", seed, self.t + 1, geo.reduce_point(0, 0, 1000), {"type": "Hail"})),
            ("time", envelope.build("liftcharge", "report", seed, self.t + 60, geo.reduce_point(0, 0, 1000), {"type": "Hail"})),
            ("geo", envelope.build("liftcharge", "report", seed, self.t, {"type": "point", "p": [1, 1], "prec": 1000}, {"type": "Hail"})),
            ("body", envelope.build("liftcharge", "report", seed, self.t, geo.reduce_point(0, 0, 1000), {"type": "Alien"})),
            ("realm", envelope.build("nope", "report", seed, self.t, geo.reduce_point(0, 0, 1000), {"type": "Hail"})),
        ]
        for code, wire in cases:
            with self.assertRaises(Reject) as cm:
                self.srv.submit(wire)
            self.assertEqual(cm.exception.code, code)

    def test_lc_type_count(self):
        five = " + ".join(["Tornado", "Funnel cloud", "Wall cloud", "Hail", "Damaging wind"])
        six = five + " + Lightning"
        self.assertIsNone(policy.lc_body("report", {"type": five}))
        self.assertEqual(policy.lc_body("report", {"type": six}), "body.type")
        self.assertEqual(policy.lc_body("report", {"type": "Hail + Hail"}), "body.type")
        self.assertIsNone(policy.lc_body("report", {"type": "Cool cloud", "magnitude": "Mammatus"}))

    def test_lc_sizes(self):
        ok = [{"type": "Hail", "magnitude": "1.75 in", "hail_in100": 175},
              {"type": "Damaging wind", "wind_mph": 60, "wind_meas": False},
              {"type": "Hail + Damaging wind", "hail_in100": 100, "wind_mph": 70, "wind_meas": True}]
        for b in ok:
            self.assertIsNone(policy.lc_body("report", b), b)
        bad = [({"type": "Hail", "hail_in100": 1.75}, "body.hail_in100"),
               ({"type": "Hail", "hail_in100": True}, "body.hail_in100"),
               ({"type": "Hail", "hail_in100": 0}, "body.hail_in100"),
               ({"type": "Hail", "hail_in100": 5000}, "body.hail_in100"),
               ({"type": "Damaging wind", "wind_mph": "60"}, "body.wind_mph"),
               ({"type": "Damaging wind", "wind_meas": True}, "body.wind_meas"),
               ({"type": "Damaging wind", "wind_mph": 60, "wind_meas": 1}, "body.wind_meas"),
               ({"type": "Hail", "size": 1}, "body.type")]
        for b, code in bad:
            self.assertEqual(policy.lc_body("report", b), code, b)
        seed = os.urandom(32)
        w = envelope.build("liftcharge", "report", seed, self.t, geo.reduce_point(44985072, -93214144, 1000),
                           {"type": "Hail", "magnitude": "1.75 in / 44 mm (golf ball)", "hail_in100": 175})
        h = self.srv.submit(w, "1.2.3.4")["hash"]
        items = self.srv.query("liftcharge", (44_000_000, -94_000_000, 46_000_000, -93_000_000))
        self.assertEqual([i["wire"]["env"]["body"]["hail_in100"] for i in items if i["hash"] == h], [175])

    def test_lc_seen(self):
        for b in ({"type": "Tornado", "seen_mi": 5, "seen_dir": "SW"}, {"type": "Wall cloud", "seen_mi": 20, "seen_dir": "N"}):
            self.assertIsNone(policy.lc_body("report", b), b)
        for b in ({"type": "Tornado", "seen_mi": 5}, {"type": "Tornado", "seen_dir": "SW"},
                  {"type": "Tornado", "seen_mi": 0, "seen_dir": "SW"}, {"type": "Tornado", "seen_mi": 21, "seen_dir": "SW"},
                  {"type": "Tornado", "seen_mi": True, "seen_dir": "SW"}, {"type": "Tornado", "seen_mi": 5, "seen_dir": "WSW"},
                  {"type": "Tornado", "seen_mi": 2.5, "seen_dir": "S"}):
            self.assertEqual(policy.lc_body("report", b), "body.seen", b)
        seed = os.urandom(32)
        w = envelope.build("liftcharge", "report", seed, self.t, geo.reduce_point(44985072, -93214144, 1000),
                           {"type": "Tornado", "seen_mi": 4, "seen_dir": "W"})
        h = self.srv.submit(w, "1.2.3.4")["hash"]
        it = [i for i in self.srv.query("liftcharge", (44_000_000, -94_000_000, 46_000_000, -93_000_000)) if i["hash"] == h][0]
        self.assertEqual((it["wire"]["env"]["body"]["seen_mi"], it["wire"]["env"]["body"]["seen_dir"]), (4, "W"))
        self.assertEqual(it["recv"], self.srv.receipt("liftcharge", h)[0]["entry"]["t"])

    def test_delete_needs_owner_and_erases(self):
        seed, w = self.report()
        h = self.srv.submit(w)["hash"]
        other = envelope.build("liftcharge", "delete", os.urandom(32), self.t, ref=h)
        self.assertRaisesRegex(Reject, "ref", self.srv.submit, other)
        self.srv.submit(envelope.build("liftcharge", "delete", seed, self.t, ref=h))
        self.assertEqual(self.srv.get(h), {"hash": h, "status": "deleted", "wire": None, "flags": 0, "confirms": 0})
        row = self.srv.c.execute("SELECT wire, key FROM m_items WHERE hash=?", (h,)).fetchone()
        self.assertEqual(row, (None, ""))
        self.assertEqual([r["entry"]["kind"] for r in self.srv.receipt("liftcharge", h)], ["report", "delete"])

    def test_supersede(self):
        seed, w = self.report()
        h = self.srv.submit(w)["hash"]
        _, w2 = self.report(seed=seed, ref=h, typ="Tornado")
        h2 = self.srv.submit(w2)["hash"]
        self.assertEqual([i["hash"] for i in self.srv.query("liftcharge")], [h2])
        _, w3 = self.report(ref=h2, typ="Lightning")   # different key
        self.assertRaises(Reject, self.srv.submit, w3)
        _, w4 = self.report(seed=seed, ref=h2, at=(45985072, -93214144))   # what is placed is never moved
        with self.assertRaises(Reject) as cm:
            self.srv.submit(w4)
        self.assertEqual(cm.exception.detail, "placed")

    def test_keyed_accepted_as_declared(self):
        k = os.urandom(32)
        _, w = self.report(key=k)
        self.assertFalse(self.srv.submit(w)["duplicate"])
        self.assertEqual(len(self.srv.query("liftcharge")), 1)

    def test_flags_hide_and_dedupe(self):
        _, w = self.report()
        h = self.srv.submit(w)["hash"]
        self.mark(h, b"acct-a")
        self.assertTrue(self.mark(h, b"acct-a")["duplicate"])
        self.assertEqual(self.srv.get(h)["flags"], 1)   # the author's own view ("Mine") sees the counts too
        for k in (b"b", b"c"):
            self.mark(h, k)
        self.assertEqual(self.srv.query("liftcharge"), [])
        self.assertEqual(self.srv.receipt("liftcharge", h)[-1]["entry"]["actor"], "sys:flags")
        self.srv.moderate(h, "unhide", "andrew")
        self.assertEqual(len(self.srv.query("liftcharge")), 1)
        self.assertEqual(self.srv.receipt("liftcharge", h)[-1]["entry"]["actor"], "op:andrew")

    def test_marks_need_host_attestation(self):
        """MERINO-MARKS (duet liftcharge#12 D1): a script minting fresh fh values must not hide or inflate anything."""
        _, w = self.report()
        h = self.srv.submit(w)["hash"]
        for bad in (dict(att=False), dict(host=b"\x09" * 32)):
            for i in range(5):
                with self.assertRaises(Reject) as e:
                    self.mark(h, b"bot%d" % i, **bad)
                self.assertEqual((e.exception.code, e.exception.detail), ("body", "att"))
        # an attestation is bound to its kind and its target: a confirm token can't be spent as a flag, nor on another item
        fh = hashlib.sha256(b"a" + h.encode()).hexdigest()
        wrong = [envelope.mark_att(HOST, "liftcharge", "confirm", h, fh), envelope.mark_att(HOST, "liftcharge", "flag", "0" * 64, fh),
                 envelope.mark_att(HOST, "liftcharge", "flag", h, "1" * 64), "AAAA", "not base64!"]
        for att in wrong:
            with self.assertRaises(Reject):
                self.srv.submit(envelope.build("liftcharge", "flag", os.urandom(32), self.t, body={"fh": fh, "att": att}, ref=h))
        self.assertEqual(self.srv.get(h)["flags"], 0)
        self.mark(h, b"a", kind="confirm")
        self.assertEqual(self.srv.get(h)["confirms"], 1)

    def test_marks_fail_closed_without_host_key(self):
        self.srv.mark_keys = {}
        _, w = self.report()
        h = self.srv.submit(w)["hash"]
        with self.assertRaises(Reject):
            self.mark(h, b"a")

    def test_unattested_realm_unchanged(self):
        self.assertTrue(policy.LIFTCHARGE.marks_attested)
        self.assertFalse(policy.AETHER.marks_attested)

    def test_media(self):
        jpg = make_jpeg()
        _, w = self.report(media_=[envelope.media_entry(jpg, "image/jpeg")])
        h = self.srv.submit(w)["hash"]
        sha = hashlib.sha256(jpg).hexdigest()
        self.assertIsNone(self.srv.get_media(sha))
        self.srv.put_media(sha, jpg)
        self.assertEqual(self.srv.get_media(sha)[0], "image/jpeg")
        self.assertEqual(self.srv.query("liftcharge")[0]["media"], [sha])
        other = make_jpeg((200, 0, 0))
        self.assertRaisesRegex(Reject, "media", self.srv.put_media, hashlib.sha256(other).hexdigest(), other)
        from PIL import Image
        b = io.BytesIO()
        ex = Image.Exif()
        ex[0x0110] = "X"
        Image.new("RGB", (8, 8)).save(b, "JPEG", exif=ex.tobytes())
        dirty = b.getvalue()
        _, w2 = self.report(media_=[envelope.media_entry(dirty, "image/jpeg")])
        self.srv.submit(w2)
        with self.assertRaises(Reject) as cm:
            self.srv.put_media(hashlib.sha256(dirty).hexdigest(), dirty)
        self.assertEqual(cm.exception.detail, "unclean")
        # media retention: bytes go after 30 days, the item stays
        self.clock.t += 31 * 86400
        self.srv.purge()
        self.assertIsNone(self.srv.get_media(sha))
        self.assertFalse(os.path.exists(self.srv._media_path(sha)))

    def test_disclosure(self):
        seed, w = self.report()
        h = self.srv.submit(w)["hash"]
        data = {"name": "A Spotter", "phone": "555-0100"}
        sig = envelope.b64u(ed25519.sign(seed, store.DISCLOSE_DOMAIN + h.encode() + b"\n" + c14n.encode(data)))
        self.assertRaisesRegex(Reject, "signature", self.srv.disclose, h, data,
                               envelope.b64u(ed25519.sign(os.urandom(32), b"x")))
        self.srv.disclose(h, data, sig)
        self.assertEqual(self.srv.disclosures("liftcharge")[0]["contact"], data)
        self.assertNotIn("555-0100", json.dumps(self.srv.query("liftcharge")))
        self.srv.submit(envelope.build("liftcharge", "delete", seed, self.t, body={"scope": "disclosure"}, ref=h))
        self.assertEqual(self.srv.disclosures("liftcharge"), [])
        self.assertEqual(len(self.srv.query("liftcharge")), 1)

    def test_one_address_holds_few_presence_tokens(self):
        cap = self.srv.realms["liftcharge"].presence_per_net
        cell = geo.snap(44985072, -93214144, 5000)
        send = lambda i, ip="203.0.113.9": self.srv.presence("liftcharge", "token-%016d" % i, *cell, ip)
        for i in range(cap):
            send(i)
        send(0)                                  # an update is not a new token
        with self.assertRaises(envelope.Reject):
            send(cap)
        send(cap, "203.0.113.10")
        self.srv.presence_stop("liftcharge", "token-%016d" % 0)
        send(cap)

    def test_presence_memory_town_mutual(self):
        with self.assertRaises(envelope.Reject):            # a raw fix is refused, not snapped
            self.srv.presence("liftcharge", "t" * 20, 44985072, -93214144)
        cell = geo.snap(44985072, -93214144, 5000)
        self.srv.presence("liftcharge", "t" * 20, *cell)
        self.assertEqual(self.srv.presence_list("liftcharge", "v" * 20), [])   # not sharing: sees nothing
        self.assertEqual(self.srv.presence_list("liftcharge", "t" * 20), [])   # only itself
        self.clock.t += 60
        self.srv.presence("liftcharge", "u" * 20, *cell)
        self.assertEqual(self.srv.presence_list("liftcharge", "t" * 20), [[cell[0], cell[1], 1, 0]])
        self.assertEqual(self.srv.presence_list("liftcharge", "u" * 20), [[cell[0], cell[1], 1, 60]])
        self.srv.presence_stop("liftcharge", "u" * 20)
        self.assertEqual(self.srv.presence_list("liftcharge", "t" * 20), [])
        self.srv.presence("liftcharge", "u" * 20, *cell)
        self.clock.t += 16 * 60
        self.assertEqual(self.srv.presence_list("liftcharge", "u" * 20), [])
        names = [r[0] for r in self.srv.c.execute("SELECT name FROM sqlite_master")]
        self.assertFalse(any("presence" in n for n in names))

    def test_aether_path(self):
        seed = os.urandom(32)
        pts = [(44_980_000 + i * 900, -93_200_000, NOW * 1000 + i * 20_000, 5) for i in range(60)]
        g = geo.reduce_path(pts, 100, 15)
        w = envelope.build("aether", "path", seed, timeq.coarsen(timeq.minute(NOW), 15), g, {"name": "Night walk"})
        self.srv.submit(w)
        self.assertEqual(self.srv.query("aether", kinds=["path"])[0]["wire"]["env"]["geo"], g)
        bad = envelope.build("aether", "report", seed, timeq.coarsen(timeq.minute(NOW), 15), geo.reduce_point(0, 0, 1000),
                             {"category": "UAP", "audience": "private"})
        self.assertRaisesRegex(Reject, "body", self.srv.submit, bad)

    def test_rate_limit(self):
        n = policy.LIFTCHARGE.rate["submit"][0]
        self.assertGreaterEqual(n, 200)   # many phones share one carrier address in an outbreak (Duet #12 D2)
        for _ in range(n):
            self.srv.submit(self.report()[1], "9.9.9.9")
        self.assertRaisesRegex(Reject, "rate", self.srv.submit, self.report()[1], "9.9.9.9")
        self.srv.submit(self.report()[1], "8.8.8.8")

    def test_edits_and_deletes_have_their_own_bucket(self):
        lc = policy.LIFTCHARGE
        old = lc.rate
        lc.rate = {"submit": (2, 3600), "change": (3, 3600), "media": (10, 3600), "flag": (10, 3600)}
        try:
            seed, w = self.report()
            h = self.srv.submit(w, "9.9.9.9")["hash"]
            self.srv.submit(self.report()[1], "9.9.9.9")          # submit bucket now full
            self.assertRaisesRegex(Reject, "rate", self.srv.submit, self.report()[1], "9.9.9.9")
            _, w2 = self.report(seed=seed, ref=h, typ="Tornado")   # an edit still goes through
            h2 = self.srv.submit(w2, "9.9.9.9")["hash"]
            self.srv.submit(envelope.build("liftcharge", "delete", seed, self.t, ref=h2), "9.9.9.9")
            self.assertEqual(self.srv.get(h2)["status"], "deleted")
        finally:
            lc.rate = old

    def test_realm_without_change_bucket_falls_back(self):
        lc = policy.LIFTCHARGE
        old = lc.rate
        lc.rate = {"submit": (1, 3600), "media": (10, 3600), "flag": (10, 3600)}
        try:
            seed, w = self.report()
            h = self.srv.submit(w, "9.9.9.9")["hash"]
            self.srv.submit(envelope.build("liftcharge", "delete", seed, self.t, ref=h), "9.9.9.9")
        finally:
            lc.rate = old

    def test_ipv6_counts_per_64(self):
        lc = policy.LIFTCHARGE
        old = lc.rate
        lc.rate = dict(old, submit=(2, 3600))
        try:
            self.srv.submit(self.report()[1], "2001:db8:1:2::1")
            self.srv.submit(self.report()[1], "2001:db8:1:2:ffff::9")
            self.assertRaisesRegex(Reject, "rate", self.srv.submit, self.report()[1], "2001:db8:1:2:abcd::7")
            self.srv.submit(self.report()[1], "2001:db8:1:3::1")   # the next /64 is someone else
        finally:
            lc.rate = old

    def test_reads_wait_for_a_write(self):
        seed, w = self.report()
        self.srv.submit(w)
        got = []
        with self.srv.lock:
            self.srv.c.execute("BEGIN IMMEDIATE")
            t = threading.Thread(target=lambda: got.append(len(self.srv.query("liftcharge"))))
            t.start()
            t.join(0.3)
            self.assertTrue(t.is_alive())   # blocked on the lock, not reading inside our transaction
            self.srv.c.execute("ROLLBACK")
        t.join(5)
        self.assertEqual(got, [1])

    def test_media_bytes_gone_file(self):
        jpg = make_jpeg()
        _, w = self.report(media_=[envelope.media_entry(jpg, "image/jpeg")])
        self.srv.submit(w)
        sha = hashlib.sha256(jpg).hexdigest()
        self.srv.put_media(sha, jpg)
        self.assertEqual(self.srv.media_bytes(sha), ("image/jpeg", jpg))
        os.remove(self.srv._media_path(sha))
        self.assertIsNone(self.srv.media_bytes(sha))

class Lifecycle(ServerBase):
    """Deletion, edits and retention: what is gone must be gone, and an edit must not shed anything."""
    SECRET = "zebra-quartz-notes"

    def noted(self, seed, ref=None, typ="Hail", media_=()):
        g = geo.reduce_point(44985072, -93214144, 1000)
        return envelope.build("liftcharge", "report", seed, self.t, g, {"type": typ, "notes": self.SECRET}, media_, ref)

    def chain(self, seed, n=3):
        hs, ref = [], None
        for typ in ("Hail", "Tornado", "Lightning")[:n]:
            ref = self.srv.submit(self.noted(seed, ref, typ))["hash"]
            hs.append(ref)
        return hs

    def on_disk(self, text):
        n = 0
        for name in os.listdir(self.tmp.name):
            if name.startswith("m.db") and not name.endswith("-shm"):
                with open(os.path.join(self.tmp.name, name), "rb") as f:
                    n += f.read().count(text.encode())
        return n

    def rows(self):
        return self.srv.c.execute("SELECT status, wire, key FROM m_items ORDER BY seq").fetchall()

    def test_owner_delete_takes_every_earlier_version(self):
        seed = os.urandom(32)
        a, b, c = self.chain(seed)
        other = self.srv.submit(self.report()[1])["hash"]
        rec = self.srv.submit(envelope.build("liftcharge", "delete", seed, self.t, ref=c))["receipt"]
        self.assertEqual(rec["entry"]["subject"], c)
        self.assertEqual([r[:2] for r in self.rows()][:3], [("deleted", None)] * 3)
        self.assertEqual(self.srv.get(other)["status"], "visible")
        for h in (a, b, c):   # every erased version has its own ledger line
            self.assertEqual(self.srv.receipt("liftcharge", h)[-1]["entry"]["kind"], "delete")
        self.assertTrue(ledger.verify_chain(self.srv.pub("liftcharge"), self.srv.ledger("liftcharge"), prev=ledger.ZERO))

    def test_delete_of_an_old_version_leaves_the_newer(self):
        seed = os.urandom(32)
        a, b, c = self.chain(seed)
        self.srv.submit(envelope.build("liftcharge", "delete", seed, self.t, ref=b))
        self.assertEqual([r[0] for r in self.rows()], ["deleted", "deleted", "visible"])

    def test_operator_delete_takes_every_version_and_accepts_an_old_one(self):
        a, b, c = self.chain(os.urandom(32))
        for action in ("hide", "unhide"):     # an old version is not on show, so there is nothing to hide
            self.assertRaisesRegex(Reject, "ref", self.srv.moderate, a, action, "andrew")
        self.srv.moderate(a, "delete", "andrew")
        self.assertEqual([r[0] for r in self.rows()], ["deleted", "superseded", "visible"])
        self.assertEqual(self.srv.moderate(c, "delete", "andrew")["entry"]["subject"], c)
        self.assertEqual([r[:2] for r in self.rows()], [("deleted", None)] * 3)
        self.assertEqual(self.srv.receipt("liftcharge", b)[-1]["entry"]["actor"], "op:andrew")
        self.assertRaisesRegex(Reject, "ref", self.srv.moderate, c, "delete", "andrew")

    def test_deleted_text_leaves_the_files(self):
        seed = os.urandom(32)
        self.srv.submit(self.report()[1])
        c = self.chain(seed)[-1]
        self.assertGreater(self.on_disk(self.SECRET), 0)
        self.srv.submit(envelope.build("liftcharge", "delete", seed, self.t, ref=c))
        self.assertEqual(self.on_disk(self.SECRET), 0)
        self.srv.moderate(self.chain(os.urandom(32))[-1], "delete", "andrew")
        self.assertEqual(self.on_disk(self.SECRET), 0)
        self.chain(os.urandom(32))
        self.clock.t += 91 * 86400
        self.srv.purge()
        self.assertEqual(self.on_disk(self.SECRET), 0)

    def test_revoked_contact_leaves_the_files(self):
        seed, w = self.report()
        h = self.srv.submit(w)["hash"]
        data = {"phone": "555-0100-zebra"}
        self.srv.disclose(h, data, envelope.b64u(ed25519.sign(seed, store.DISCLOSE_DOMAIN + h.encode() + b"\n" + c14n.encode(data))))
        self.assertGreater(self.on_disk("555-0100-zebra"), 0)
        self.srv.submit(envelope.build("liftcharge", "delete", seed, self.t, body={"scope": "disclosure"}, ref=h))
        self.assertEqual(self.on_disk("555-0100-zebra"), 0)

    def test_a_reader_delays_the_wipe_and_purge_finishes_it(self):
        import sqlite3
        seed = os.urandom(32)
        c = self.chain(seed)[-1]
        r = sqlite3.connect(os.path.join(self.tmp.name, "m.db"), isolation_level=None)
        r.execute("BEGIN")
        r.execute("SELECT COUNT(*) FROM m_items").fetchone()
        self.srv.submit(envelope.build("liftcharge", "delete", seed, self.t, ref=c))   # still answers
        self.assertEqual(self.srv.get(c)["status"], "deleted")
        r.execute("COMMIT")
        r.close()
        self.srv.purge()
        self.assertEqual(self.on_disk(self.SECRET), 0)

    def test_open_cleans_a_database_from_before_secure_delete(self):
        import sqlite3
        db = os.path.join(self.tmp.name, "m.db")
        c = self.chain(os.urandom(32))
        self.srv.c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.srv.c.close()
        old = sqlite3.connect(db, isolation_level=None)
        old.execute("PRAGMA secure_delete=OFF")
        old.execute("PRAGMA user_version=0")
        old.execute("UPDATE m_items SET status='deleted', wire=NULL, key=''")
        old.close()
        self.assertGreater(self.on_disk(self.SECRET), 0)
        self.srv = store.Server(db, policy.REALMS, self.srv.seeds, self.srv.media_dir, clock=self.clock)
        self.assertEqual(self.on_disk(self.SECRET), 0)
        self.assertEqual(len(self.srv.ledger("liftcharge")), 5)

    # ---- edits and marks
    def test_edit_keeps_flags_not_confirms(self):
        seed = os.urandom(32)
        a = self.srv.submit(self.noted(seed))["hash"]
        self.mark(a, b"a")
        self.mark(a, b"b")
        self.mark(a, b"c", kind="confirm")
        b = self.srv.submit(self.noted(seed, a, "Tornado"))["hash"]
        got = self.srv.get(b)
        self.assertEqual((got["status"], got["flags"], got["confirms"]), ("visible", 2, 0))
        self.mark(b, b"d")
        self.assertEqual(self.srv.get(b)["status"], "hidden")
        c = self.srv.submit(self.noted(seed, b, "Lightning"))["hash"]
        self.assertEqual((self.srv.get(c)["status"], self.srv.get(c)["flags"]), ("hidden", 3))

    def test_unhide_starts_the_count_again(self):
        _, w = self.report()
        h = self.srv.submit(w)["hash"]
        for k in (b"a", b"b", b"c"):
            self.mark(h, k)
        self.srv.moderate(h, "unhide", "andrew")
        self.assertTrue(self.mark(h, b"a")["duplicate"])   # one flag per account, reviewed or not
        self.assertEqual(self.srv.get(h)["flags"], 0)
        self.mark(h, b"d")
        self.mark(h, b"e")
        self.assertEqual(self.srv.get(h)["status"], "visible")
        self.mark(h, b"f")
        self.assertEqual(self.srv.get(h)["status"], "hidden")

    # ---- media
    def with_media(self):
        jpg = make_jpeg()
        seed = os.urandom(32)
        h = self.srv.submit(self.noted(seed, media_=[envelope.media_entry(jpg, "image/jpeg")]))["hash"]
        sha = hashlib.sha256(jpg).hexdigest()
        self.srv.put_media(sha, jpg)
        return seed, h, sha, jpg

    def files(self):
        return [f for _, _, fs in os.walk(self.srv.media_dir) for f in fs]

    def test_expired_media_is_not_taken_back(self):
        _, _, sha, jpg = self.with_media()
        self.srv.put_media(sha, jpg)          # a retry of a finished upload is fine
        self.clock.t += 31 * 86400
        self.srv.purge()
        with self.assertRaises(Reject) as cm:
            self.srv.put_media(sha, jpg)
        self.assertEqual((cm.exception.code, cm.exception.detail), ("media", "expired"))
        self.assertEqual(self.files(), [])

    def test_same_bytes_in_a_new_report_are_accepted(self):
        _, _, sha, jpg = self.with_media()
        self.clock.t += 31 * 86400
        self.srv.purge()
        self.t = timeq.coarsen(timeq.minute(self.clock.t), 5)
        self.srv.submit(self.noted(os.urandom(32), media_=[envelope.media_entry(jpg, "image/jpeg")]))
        self.srv.put_media(sha, jpg)
        self.assertEqual(self.srv.media_bytes(sha), ("image/jpeg", jpg))

    def test_purge_removes_stray_files_only(self):
        _, _, sha, _ = self.with_media()
        stray = "ab" * 32
        d = os.path.join(self.srv.media_dir, "ab")
        os.makedirs(d, exist_ok=True)
        for name in (stray, stray + ".tmp", "README"):
            with open(os.path.join(d, name), "wb") as f:
                f.write(b"x")
        self.srv.purge()
        self.assertEqual(sorted(self.files()), sorted([sha, "README"]))   # not ours: left alone

    def test_failed_delete_keeps_the_file(self):
        seed, h, sha, jpg = self.with_media()
        real = self.srv._append
        self.srv._append = lambda *a: (_ for _ in ()).throw(RuntimeError("disk full"))
        with self.assertRaises(RuntimeError):
            self.srv.submit(envelope.build("liftcharge", "delete", seed, self.t, ref=h))
        self.srv._append = real
        self.assertEqual(self.srv.media_bytes(sha), ("image/jpeg", jpg))   # rolled back, so all of it is
        self.srv.submit(envelope.build("liftcharge", "delete", seed, self.t, ref=h))
        self.assertEqual(self.files(), [])

    # ---- limits
    def test_limits_are_clamped(self):
        for _ in range(3):
            self.srv.submit(self.report()[1])
        self.srv.c.executemany("INSERT INTO m_ledger VALUES('liftcharge',?,'','report','x',0,'key','','')",
                               [(i,) for i in range(4, 5104)])
        for n in (-1, 0):
            self.assertEqual(len(self.srv.query("liftcharge", limit=n)), 1)
            self.assertEqual(len(self.srv.ledger("liftcharge", limit=n)), 1)
        self.assertEqual(len(self.srv.ledger("liftcharge", start=-5, limit=10 ** 30)), 5000)

    def test_presence_forgets_without_a_reader(self):
        cell = geo.snap(44985072, -93214144, 5000)
        for i in range(50):
            self.srv.presence("liftcharge", "%020d" % i, *cell)
        self.clock.t += 10 * 60
        self.srv.presence("liftcharge", "%020d" % 0, *cell)     # refreshed: stays
        self.clock.t += 6 * 60
        self.srv.presence("liftcharge", "n" * 20, *cell)
        self.assertEqual(len(self.srv._presence), 2)
        self.clock.t += 16 * 60
        self.srv.presence_expire()                              # what the service's timer calls
        self.assertEqual(self.srv._presence, {})

    def test_presence_and_disclose_are_limited_stop_is_not(self):
        lc = policy.LIFTCHARGE
        old = lc.rate
        lc.rate = dict(old, presence=(2, 3600), disclose=(2, 3600))
        cell = geo.snap(44985072, -93214144, 5000)
        try:
            for i in range(2):
                self.srv.presence("liftcharge", "%020d" % i, *cell, ident="9.9.9.9")
            self.assertRaisesRegex(Reject, "rate", self.srv.presence, "liftcharge", "%020d" % 2, *cell, ident="9.9.9.9")
            self.srv.presence("liftcharge", "%020d" % 2, *cell, ident="8.8.8.8")
            for _ in range(5):
                self.srv.presence_stop("liftcharge", "%020d" % 0)
            h = self.srv.submit(self.report()[1])["hash"]
            for _ in range(2):
                self.assertRaisesRegex(Reject, "signature", self.srv.disclose, h, {"a": "b"}, "AAAA", "9.9.9.9")
            self.assertRaisesRegex(Reject, "rate", self.srv.disclose, h, {"a": "b"}, "AAAA", "9.9.9.9")
        finally:
            lc.rate = old



class LiveTier(unittest.TestCase):
    """SPEC 4.8: signed-in road-level sharing, memory only, block grid, realm opt-in."""
    def setUp(self):
        self.clock = Clock()
        self.lv = live.Live(policy.REALMS, clock=self.clock)
        self.pt = geo.snap(44985072, -93214144, geo.LEVELS["block"])

    def test_realm_opt_in(self):
        self.assertTrue(policy.LIFTCHARGE.presence_live)
        self.assertFalse(policy.AETHER.presence_live)
        for r in ("aether", "nope"):
            with self.assertRaises(Reject):
                self.lv.point(r, "a", "Ann", *self.pt)
            with self.assertRaises(Reject):
                self.lv.list(r, "a")

    def test_only_reduced_points(self):
        with self.assertRaises(Reject):                               # the raw fix
            self.lv.point("liftcharge", "a", "Ann", 44985072, -93214144)
        with self.assertRaises(Reject):                               # a 1 m cell is not on the 100 m grid
            self.lv.point("liftcharge", "a", "Ann", *geo.snap(44985072, -93214144, 1))
        for hdg in (5, 360, -10, True, 90.0, "90"):
            with self.assertRaises(Reject):
                self.lv.point("liftcharge", "b%r" % (hdg,), "Ann", *self.pt, hdg=hdg)
        for mph in (3, -5, 205, False, 10.0):
            with self.assertRaises(Reject):
                self.lv.point("liftcharge", "c%r" % (mph,), "Ann", *self.pt, mph=mph)
        for name in ("", "  ", "x" * 41, 7, None):
            with self.assertRaises(Reject):
                self.lv.point("liftcharge", "d%r" % (name,), name, *self.pt)
        self.assertEqual(self.lv.point("liftcharge", "a", "Ann", *self.pt, hdg=350, mph=200), self.pt)

    def test_list_newest_first_self_left_out_and_ttl(self):
        self.lv.point("liftcharge", "a", "Ann", *self.pt, hdg=90, mph=45)
        self.clock.t += 60
        self.lv.point("liftcharge", "b", " Bo\x07b  ", *self.pt)
        got = self.lv.list("liftcharge", "a")
        self.assertEqual(got, {"points": [["Bob", self.pt[0], self.pt[1], None, None, 0, None]], "county": []})
        got = self.lv.list("liftcharge", "zz")
        self.assertEqual([r[0] for r in got["points"]], ["Bob", "Ann"])
        self.assertEqual(got["points"][1][3:], [90, 45, 60, None])
        self.clock.t += live.LIVE_TTL_S + 1 - 60                        # Ann expires, Bob is 15 min old exactly
        self.assertEqual([r[0] for r in self.lv.list("liftcharge", "zz")["points"]], ["Bob"])
        self.clock.t += 60
        self.assertEqual(self.lv.list("liftcharge", "zz"), {"points": [], "county": []})
        self.assertEqual(self.lv.count("liftcharge"), 0)

    def test_hide_without_county_is_stop_with_county_shows_only_that(self):
        self.lv.point("liftcharge", "a", "Ann", *self.pt, hdg=10, mph=5)
        self.lv.hide("liftcharge", "a", "Ann")
        self.assertEqual(self.lv.list("liftcharge", "zz"), {"points": [], "county": []})
        self.clock.t += 30
        self.lv.point("liftcharge", "a", "Ann", *self.pt)
        self.lv.hide("liftcharge", "a", "Ann", "Dakota County, MN")
        self.assertEqual(self.lv.list("liftcharge", "zz"), {"points": [], "county": [["Ann", "Dakota County, MN", 0, None]]})
        for bad in ("", "x" * 49, 12):
            with self.assertRaises(Reject):
                self.lv.hide("liftcharge", "a", "Ann", bad)
        self.lv.stop("liftcharge", "a")
        self.assertEqual(self.lv.count("liftcharge"), 0)

    def test_host_tag_listed_with_the_point_and_validated(self):
        self.lv.point("liftcharge", "a", "Ann", *self.pt, tag="k3x9a0b1c2d4")
        self.lv.point("liftcharge", "b", "Ann", *self.pt)               # same first name, no tag
        rows = {r[6]: r for r in self.lv.list("liftcharge", "zz")["points"]}
        self.assertEqual(set(rows), {"k3x9a0b1c2d4", None})
        self.lv.hide("liftcharge", "a", "Ann", "Dakota County, MN", tag="k3x9a0b1c2d4")
        self.assertEqual([r[3] for r in self.lv.list("liftcharge", "zz")["county"]], ["k3x9a0b1c2d4"])
        for bad in ("", "abc", "A" * 8, "x" * 17, "ab cd efg", 12, b"abcdefgh"):
            with self.assertRaises(Reject):
                self.lv.point("liftcharge", "t%r" % (bad,), "Ann", *self.pt, tag=bad)

    def test_points_rate_limited_but_hide_and_stop_never(self):
        self.lv.point("liftcharge", "a", "Ann", *self.pt)
        with self.assertRaises(Reject) as e:
            self.lv.point("liftcharge", "a", "Ann", *self.pt)
        self.assertEqual(e.exception.code, "rate")
        for _ in range(50):
            self.lv.hide("liftcharge", "a", "Ann", "Somewhere")
            self.lv.stop("liftcharge", "a")
        self.clock.t += live.POINT_EVERY_S
        self.lv.point("liftcharge", "a", "Ann", *self.pt)
        self.lv.point("liftcharge", "b", "Bob", *self.pt)            # per ident, not global

    def test_memory_only_and_bounded(self):
        self.lv.point("liftcharge", "LC-QWERTY12", "Ann", *self.pt)
        self.assertNotIn(b"LC-QWERTY12", b"".join(self.lv._held))     # keyed by HMAC, not the ident
        old = live.LIVE_HELD_MAX
        live.LIVE_HELD_MAX = 2
        try:
            self.lv.point("liftcharge", "b", "Bob", *self.pt)
            with self.assertRaises(Reject):
                self.lv.point("liftcharge", "c", "Cy", *self.pt)
            self.clock.t += live.POINT_EVERY_S
            self.lv.point("liftcharge", "LC-QWERTY12", "Ann", *self.pt)   # an existing sharer can still update
        finally:
            live.LIVE_HELD_MAX = old
        self.assertEqual(len(self.lv.list("liftcharge", None, limit=1)["points"]), 1)


class Limits(unittest.TestCase):
    def test_net_key(self):
        self.assertEqual(net_key("1.2.3.4"), "1.2.3.4")
        self.assertEqual(net_key("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64")
        self.assertEqual(net_key("2001:DB8:1:2::9"), "2001:db8:1:2::/64")
        self.assertEqual(net_key("::ffff:1.2.3.4"), "1.2.3.4")
        self.assertEqual(net_key("fe80::1%eth0"), "fe80::/64")
        self.assertEqual(net_key("not-an-ip"), "not-an-ip")
        self.assertEqual(net_key(None), "")

    def test_rotation_forgets(self):
        c = Clock()
        lim = Limiter(c)
        self.assertFalse(lim.hit("x", 1))
        self.assertTrue(lim.hit("x", 1))
        c.t += 86400
        self.assertFalse(lim.hit("x", 1))


class Http(ServerBase):
    def test_roundtrip(self):
        from http.server import ThreadingHTTPServer
        from merino import service
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), service.handler(self.srv, "/api/merino"))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d/api/merino" % httpd.server_port
        try:
            jpg = make_jpeg()
            _, w = self.report(media_=[envelope.media_entry(jpg, "image/jpeg")])
            req = urllib.request.Request(base + "/v1/submit", json.dumps(w).encode(), {"Content-Type": "application/json"})
            out = json.load(urllib.request.urlopen(req))
            sha = hashlib.sha256(jpg).hexdigest()
            urllib.request.urlopen(urllib.request.Request(base + "/v1/media/" + sha, jpg, method="PUT"))
            r = urllib.request.urlopen(base + "/v1/media/" + sha)
            self.assertEqual(r.read(), jpg)
            self.assertEqual(r.headers["Cache-Control"], "private, max-age=3600")   # no shared cache (Duet #12 D3)
            os.remove(self.srv._media_path(sha))   # purged between check and read: 404, not a dropped connection
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(base + "/v1/media/" + sha)
            self.assertEqual(cm.exception.code, 404)
            real = self.srv.query
            self.srv.query = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(base + "/v1/liftcharge/items")
            self.assertEqual((cm.exception.code, json.load(cm.exception)), (500, {"error": "server"}))
            self.srv.query = real
            items = json.load(urllib.request.urlopen(base + "/v1/liftcharge/items"))["items"]
            self.assertEqual(items[0]["hash"], out["hash"])
            head = json.load(urllib.request.urlopen(base + "/v1/liftcharge/head"))
            self.assertEqual(head["head"]["hash"], out["receipt"]["hash"])
            bad = json.loads(json.dumps(w))
            bad["env"]["t"] -= 5
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(urllib.request.Request(base + "/v1/submit", json.dumps(bad).encode()))
            self.assertEqual(json.load(cm.exception)["error"], "signature")
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_limits_over_http(self):
        from http.server import ThreadingHTTPServer
        from merino import service
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), service.handler(self.srv, "/api/merino"))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d/api/merino/v1/liftcharge" % httpd.server_port
        try:
            for _ in range(3):
                self.srv.submit(self.report()[1])
            for path, key in (("/items?", "items"), ("/ledger?start=-9&", "entries")):
                for limit, n in ((-1, 1), (0, 1), (2, 2), (10 ** 30, 3)):
                    got = json.load(urllib.request.urlopen("%s%slimit=%d" % (base, path, limit)))
                    self.assertEqual(len(got[key]), n, (path, limit))
            for path in ("/items?since=%d" % 10 ** 30, "/ledger?start=%d" % 10 ** 30, "/items?limit=x"):
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    urllib.request.urlopen(base + path)
                self.assertEqual(cm.exception.code, 400, path)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_presence_over_http(self):
        from http.server import ThreadingHTTPServer
        from merino import service
        lc, old = policy.LIFTCHARGE, policy.LIFTCHARGE.rate
        lc.rate = dict(old, presence=(1, 3600), disclose=(1, 3600))
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), service.handler(self.srv, "/api/merino"))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d/api/merino/v1/" % httpd.server_port

        def post(path, body, ip):
            r = urllib.request.Request(base + path, json.dumps(body).encode(), {"X-Real-IP": ip})
            try:
                return urllib.request.urlopen(r).status
            except urllib.error.HTTPError as e:
                return e.code
        cell = geo.snap(44985072, -93214144, 5000)
        here = {"realm": "liftcharge", "token": "a" * 20, "lat": cell[0], "lon": cell[1]}
        try:
            self.assertEqual([post("presence", here, ip) for ip in ("9.9.9.9", "9.9.9.9", "8.8.8.8")], [200, 429, 200])
            self.assertEqual(post("presence", {"realm": "liftcharge", "token": "a" * 20, "stop": True}, "9.9.9.9"), 200)
            bad = {"subject": self.srv.submit(self.report()[1])["hash"], "data": {"a": "b"}, "sig": "AAAA"}
            self.assertEqual([post("disclose", bad, ip) for ip in ("9.9.9.9", "9.9.9.9", "8.8.8.8")], [400, 429, 400])
        finally:
            lc.rate = old
            httpd.shutdown()
            httpd.server_close()

    def test_audit_cli(self):
        import contextlib
        import io as _io
        import socket
        from http.server import ThreadingHTTPServer
        from merino import service
        from merino.__main__ import main
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), service.handler(self.srv, "/api/merino"))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d/api/merino" % httpd.server_port
        gai = socket.getaddrinfo
        try:
            for _ in range(2):
                _, w = self.report()
                self.srv.submit(w)
            out = _io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main(["audit", base, "liftcharge", "--ipv4"])
            self.assertEqual(rc, 0)
            self.assertIn("ok 2 entries", out.getvalue())
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["audit", base, "liftcharge", "--pin", self.srv.head("liftcharge")["pub"]]), 0)
                self.assertEqual(main(["audit", base, "liftcharge", "--pin", envelope.b64u(bytes(32))]), 1)
            self.assertIn("KEY MISMATCH", out.getvalue())
        finally:
            socket.getaddrinfo = gai
            httpd.shutdown()
            httpd.server_close()


class PgLedger(unittest.TestCase):
    SEED = bytes(range(32))

    def chain(self, n, signed=True, t=NOW // 60):   # t is unix minutes (SPEC 5)
        rows, prev = [], ledger.ZERO
        for seq in range(1, n + 1):
            e = {"seq": seq, "prev": prev, "kind": "report", "subject": "a" * 64, "t": t, "actor": "key"}
            h = ledger.entry_hash(e)
            sig = envelope.b64u(ed25519.sign(self.SEED, b"merino-ledger/1\n" + bytes.fromhex(h))) if signed else None
            rows.append(dict(e, hash=h, sig=sig))
            prev = h
        return rows

    def pub(self):
        return ed25519.public_key(self.SEED)

    def test_clean_chain(self):
        self.assertEqual(cli.pg_check(self.pub(), self.chain(3)), ([], None))

    def test_unsigned_rows_are_listed(self):
        rows = self.chain(3)
        rows[2]["sig"] = None
        unsigned, err = cli.pg_check(self.pub(), rows)
        self.assertIsNone(err)
        self.assertEqual([r["seq"] for r in unsigned], [3])

    def test_tampered_row(self):
        rows = self.chain(3)
        rows[1]["subject"] = "b" * 64
        self.assertEqual(cli.pg_check(self.pub(), rows), (None, "chain broken at seq 2"))

    def test_missing_row(self):
        rows = self.chain(3)
        del rows[1]
        self.assertEqual(cli.pg_check(self.pub(), rows), (None, "chain broken at seq 3"))

    def test_foreign_signature(self):
        rows = self.chain(2)
        rows[1]["sig"] = envelope.b64u(ed25519.sign(bytes(32), b"merino-ledger/1\n" + bytes.fromhex(rows[1]["hash"])))
        self.assertEqual(cli.pg_check(self.pub(), rows), (None, "bad existing signature at seq 2"))

    def test_empty_is_ok(self):
        self.assertEqual(cli.pg_verdict("aether", [], [], 3600, NOW), ("ok aether: 0 rows, nothing to sign yet", 0))

    def test_quiet_signed_ledger_is_ok_however_old(self):
        rows = self.chain(2, t=NOW // 60 - 10 ** 6)
        self.assertEqual(cli.pg_verdict("aether", rows, [], 3600, NOW)[1], 0)

    def test_fresh_unsigned_is_ok_old_unsigned_is_stale(self):
        rows = self.chain(2, signed=False, t=(NOW - 600) // 60)
        self.assertEqual(cli.pg_verdict("aether", rows, rows, 3600, NOW)[1], 0)
        self.assertIn("oldest 600 s", cli.pg_verdict("aether", rows, rows, 3600, NOW - NOW % 60)[0])
        line, rc = cli.pg_verdict("aether", rows, rows, 300, NOW)
        self.assertEqual(rc, 1)
        self.assertTrue(line.startswith("STALE aether: 2 rows"))


if __name__ == "__main__":
    unittest.main()
