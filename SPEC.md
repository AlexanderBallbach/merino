# Merino 1 — specification

Merino is the shared engine under citizen-science reporting apps (first users:
LiftCharge / Storm Spotter and the Aether Guild Atlas + Field Companion). It
covers what a report *is* on the wire, how location, time and media are reduced
before they leave the phone, how a report keeps a verifiable chain of custody
without naming its author, and what a server is allowed to keep.

## 1. Principles

1. **Everything that leaves the device is public.** Assume every byte a server
   receives will eventually be read by someone hostile: a breach, a subpoena,
   a future owner. Privacy reductions therefore run **on the device, before
   upload**. A server re-checks them (defence in depth) but never relies on
   keeping a more precise copy secret, because it never has one. The one
   exception is a held record (section 11), in a realm that offers it, for a
   person who chose to keep something on their account.
2. **Custody without identity.** A report can be proven unaltered since
   submission, and its place in the server's history proven, with no name,
   account, device id or IP attached.
3. **Hold nothing worth subpoenaing.** No IP addresses, no exact positions the
   user did not deliberately publish, no device fingerprints, no access logs
   with coordinates. Short, written retention. Deletion means deletion.
4. **No brokers.** No third-party SDKs, analytics, ad ids or data sales.
   Third-party fetches that would reveal a user's location (tiles, weather
   APIs) go through the operator's server where practical.
5. **Consent is per disclosure.** Any disclosure beyond the default (an exact
   pin, contact details for an agency, live position) is opt-in, visible at the
   moment it happens, scoped to a purpose, and revocable.

## 2. Threat model

| Adversary | Gets | Merino's answer |
|---|---|---|
| Anyone reading the public API | Everything public | Public data is already reduced; nothing links two anonymous reports |
| Database breach / seizure / subpoena of the operator | Every table, every log | Tables hold only reduced data; no IPs; no device ids on rows; contact details only for users who opted in, deletable |
| Operator tampering with a report or its history | Write access to the DB | Signed envelopes + a hash-chained ledger whose head is published; any edit or silent deletion breaks verification |
| Forger posting fake reports as someone else | API access | Ed25519 signatures; edits/deletes need the original report key |
| Data broker / SDK | Nothing, unless an app ships an SDK | Rule 4; apps carry no analytics |
| Network observer / CDN (Cloudflare) | TLS terminates at the CDN, so it sees request contents and client IPs | Cannot be solved by the app; reduced-on-device data limits what it sees. Documented, not hidden |
| Averaging attack (many reports from one home) | Repeated reduced points | Deterministic grid: the same place always snaps to the same cell centre, so repeated reports do not narrow it down |

Out of scope: a compromised phone, and a user who chooses to publish an exact
pin of their home. Merino makes that choice explicit; it does not forbid it.

## 3. Canonical encoding (`merino-c14n`)

Everything signed or hashed is encoded this way, identically in every
implementation:

- Values: objects, arrays, strings, integers, `true`, `false`, `null`.
  **No floating point anywhere** — coordinates are integer microdegrees.
- Integers: `-(2^53-1) .. 2^53-1`, plain decimal, no leading zeros, `-0` is `0`.
- Object keys: `[a-z0-9_]{1,32}`, sorted by byte value, no duplicates.
- Strings: UTF-8. Escape `"` as `\"`, `\` as `\\`, and code points below
  U+0020 as `\u00XX` (lower-case hex). Nothing else is escaped.
- No whitespace.

## 4. Location reduction

### 4.1 Precision ladder

| Level | Cell | Typical use |
|---|---|---|
| `exact` | ~1 m | When the user picks it. Exact or coarse is always the user's choice; a realm may set a floor but the shipped realms do not |
| `block` | 100 m | Paths, phenomena the user is not standing at |
| `neighborhood` | 1 km | **Default for reports** |
| `town` | 5 km | Default inside a privacy zone; live presence |
| `region` | 25 km | Sensitive reports |

### 4.2 Grid snap

Coordinates are integer microdegrees (`lat_e6`, `lon_e6`). For a cell size of
`m` metres:

```
lat_step = max(1, round(m * 1_000_000 / 111_320))        (round half up)
lat_c    = floor(lat_e6 / lat_step) * lat_step + lat_step // 2, clamped to ±90_000_000
band     = min(89, abs(lat_c) // 1_000_000)
lon_step = min(360_000_000, lat_step * LON_MULT[band] // 1000)
x        = lon_e6 + 180_000_000
lon_c    = floor(x / lon_step) * lon_step + lon_step // 2 - 180_000_000, clamped to ±180_000_000
```

`LON_MULT[d] = ceil(1000 / cos(min(d + 1, 89) degrees))` is a fixed 90-entry
table (in `vectors/lon_mult.json`), using the band's poleward edge so a cell is
never narrower east-west than it is north-south. A table rather than a runtime
`cos()` keeps every implementation bit-identical.

Properties every implementation must keep: a cell centre snaps to itself
(so a server can check `snap(p) == p` to confirm a point is reduced), and the
same input always gives the same output (no randomness — random jitter is
averaged away by repeated reports, a fixed grid is not). Snapping goes to the
cell **centre**, never to an edge: truncating digits moves every point the same
way (south-west in the northern/eastern hemispheres), a drift anyone can predict
and undo on average. Centre snapping has zero mean error.

### 4.3 Privacy zones (device only)

The user can mark circles (home, work, a friend's house). They are stored only
on the device and never uploaded. A report placed inside a zone (plus a 500 m
margin) is raised to at least `town`; a path drops every point inside one.

### 4.4 Paths

Before upload, in order:
1. Drop points with a GPS accuracy worse than 100 m.
2. Drop points inside privacy zones.
3. Trim the first and last 300 m of travelled distance (where a walk starts and
   ends is usually where someone lives or parked). On by default; the user may
   turn it off (`trim_m = 0`), in which case a short path is not dropped for it.
4. Snap each point to the path precision (default `block`).
5. Drop consecutive duplicates.
6. Time: absolute timestamps are replaced by seconds since the first kept
   point, rounded to 60 s; the start time is coarsened like any other time.
   A realm may drop times entirely.

A path that has fewer than 2 points after this is not uploaded.

### 4.5 Polygons

Vertices snapped to the polygon precision (default `block`), consecutive
duplicates removed, at least 3 distinct vertices, at most 2,000.

### 4.6 Keyed rounding (optional)

The public grid has one weakness: everyone knows where its cells are, so a
reported point says "somewhere in *this* known square", and a map of many
reports shows the grid. A user can choose **keyed rounding** instead. Each
device holds a 32-byte secret `k` (random, stored on the device and in its
settings backup, never uploaded). For a level `m > 1`:

```
H(parts...)  = HMAC-SHA256(k, "|".join(parts)); a = first 8 bytes, b = next 8 (big-endian unsigned)
(oa, ob)     = H("merino-keyed-offset", m)
oy           = oa mod lat_step
i            = floor((lat - oy) / lat_step);   s = i * lat_step + oy
band         = min(89, abs(clamp(s + lat_step // 2)) // 1_000_000)
lon_step     = min(360_000_000, lat_step * LON_MULT[band] // 1000)
ox           = ob mod lon_step
j            = floor((lon + 180_000_000 - ox) / lon_step);   w = j * lon_step + ox
(pa, pb)     = H("merino-keyed-point", m, i, j)
lat_k        = clamp(s + pa mod lat_step);   lon_k = clamp(w + pb mod lon_step - 180_000_000)
```

The grid is shifted by a secret offset, and the output is a secret but fixed
spot inside the cell instead of its centre. So:
- the result is always in the same cell size the user chose (never further);
- it is deterministic, so repeated reports from one place give one point and
  cannot be averaged toward the truth;
- across many places the error has zero mean (no direction to correct for);
- nobody without `k` can tell where the cell edges are.

`exact` is never keyed. A keyed geo carries `"mode": "keyed"`; a server checks
its declared `prec` against the realm floor but cannot check the grid, and
takes the precision as declared. Limits: changing the key, or reporting the
same place both keyed and plain, gives two different points for one place and
narrows it down — the key must survive a reinstall, and the setting is per
device, not per report.

### 4.7 What is placed is not moved

Once a report, path or polygon is accepted its geometry never changes — not by
the server (no re-snapping, no later coarsening, no backfills) and not by a
supersede: a supersede whose `geo` differs from its target's is rejected
(`geo`/`placed`). Text, status and media may be edited; to move something,
delete it and place it again, which leaves both facts in the ledger.

### 4.8 Live tier (opt-in, per realm)

Separate from the anonymous `town` presence (section 9), and only in a realm
that sets `presence_live` (the shipped `liftcharge` realm does; `aether` does
not). A signed-in person shares where they are while out, so others can see
which road they are on:

- **Identity is the host's job.** The app's own server authenticates the
  account and hands the engine an opaque id and a display name. Merino keeps no
  account data for this tier.
- **Reduced on the device.** A point must already be a `block` (100 m) cell
  centre. A heading is a multiple of 10°, a speed a multiple of 5 mph, and both
  are optional. The fix itself is never sent.
- **Hiding is decided on the device.** Each saved place gets a secret zone,
  snapped to a fixed grid, with a buffer drawn again on every trip. Nothing
  about a zone is sent. "Hidden" with no county is the same as stop: the point
  is deleted at once. "Hidden" with a county the person chose keeps only their
  name and that county.
- **Kept:** in memory only, the latest entry per person, for 15 minutes after
  its last update, keyed by an HMAC under a process secret that is never
  written. Stop, sign-out and the end of a session delete it at once.
- **Seen by** signed-in people of the same realm only, never by the public.
  Points are rate limited per person. Hide and stop never are.
- **Hide this person (2026-12-11).** The host may pass an opaque `tag` (4 to 16
  of `0-9a-z`) with a point or a county line; the list returns it as the last
  element of each row (`null` when none). It is the host's handle for one person,
  stable across sessions, so a reader can hide that person for good; it is not an
  account number and Merino cannot reverse it. Honest limit: a signed-in reader can
  tell that two sessions were the same person.

## 5. Time reduction

Times are integer **unix minutes**, floored to the realm's granularity
(LiftCharge 5, Aether 15). The server records receipt time at the same
granularity. Ordering comes from the ledger sequence, not from timestamps.

## 6. Media

Media is cleaned **before** it is hashed into the envelope, so the server can
check the hash and then check the bytes are clean; it never rewrites them
(rewriting would break the hash and the custody chain).

- JPEG: keep `SOI`, `APP0` (JFIF), `APP14` (Adobe), `DQT`, `DHT`, `DRI`,
  `SOFn`, `SOS` + scan data, `EOI`. Drop every other `APPn` (EXIF, XMP, ICC
  thumbnails, maker notes) and `COM`.
- PNG: drop `tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`.
- A JPEG with bytes after `EOI`, or a PNG with bytes after `IEND`, is not clean.
- MP4/MOV: every `udta`, `meta` and `uuid` box (top level, in `moov`, in each `trak`)
  becomes a `free` box of the same size with a zeroed payload, so chunk offsets
  do not move.

## 7. Envelopes and signatures

```json
{
  "v": 1,
  "realm": "liftcharge",
  "kind": "report",
  "nonce": "<16 random bytes, base64url>",
  "t": 29812345,
  "geo": {"type": "point", "p": [44985000, -93214000], "prec": 1000},
  "body": {"type": "Hail", "magnitude": "1.00 in", "notes": ""},
  "media": [{"sha256": "<hex>", "mime": "image/jpeg", "bytes": 182311}],
  "key": "<Ed25519 public key, base64url, 32 bytes>"
}
```

- `kind`: `report`, `path`, `polygon`, `delete`, `flag`, `confirm`.
- `geo.type`: `point` (`p` = `[lat, lon]`), `path` (`p` = `[[lat, lon, dt], ...]`
  plus `t0`), `polygon` (`p` = `[[lat, lon], ...]`).
- `delete`, `flag` and `confirm` carry `ref` (the target's envelope hash) and no `geo`.
  A `report`/`path`/`polygon` may also carry `ref`: it **supersedes** (edits) the
  target, must be signed by the target's key, and must carry the target's exact
  `geo` (4.7). Flags on the target, reviewed ones included, carry over to the
  new version, so an edit cannot shed them; confirms do not, since they vouched
  for the old text. An `fh` is bound to one hash, so an account that flagged the
  old version can flag the new one once more.
- A `delete` erases its target **and every earlier version** the target replaced.
  Naming a replaced version erases that one and those before it, not the newer.
- `delete` body may be `{"scope": "disclosure"}` to revoke only a disclosure.
- Bodies are realm policy (`policy.py`). The `liftcharge` report body is `type` (1 to 5 distinct known types joined by " + "; 3 until 2026-12-14),
  optional `magnitude` (text, 40) and `notes` (500), plus optional structured sizes
  (2026-11-29): `hail_in100` (int, hundredths of an inch, 1..1000), `wind_mph`
  (int, 1..300) and `wind_meas` (bool, only with `wind_mph`: measured vs estimated).
  Readers should prefer the numbers and fall back to the text for older reports.
  Also optional (2026-12-03): `seen_mi` (int, 1..20) with `seen_dir` (one of
  N NE E SE S SW W NW), both or neither: what the spotter saw lay about that far
  in that direction from the report's point. The point itself never moves.
- The public feed (`GET /v1/<realm>/items`) returns each item's `recv`, the
  minute the server accepted it (the same value as its ledger entry's `t`), so
  readers can tell how long after the observation a report arrived.
- `flag` / `confirm` body is `{"fh": sha256(install_secret ‖ target hash)}`,
  computed on the device, so the server can de-duplicate one install's marks on
  one item without ever seeing an install id, and marks on different items are
  unlinkable. Each mark is signed with a throwaway key.
- **Attested marks (4.3a, 2026-12-03).** A realm with `marks_attested` counts a
  mark only when the realm's host vouches that its `fh` stands for one of the
  host's accounts: the body carries `att = Ed25519(host key, "merino-mark/1\n"
  + realm + "\n" + kind + "\n" + target hash + "\n" + fh)`, checked against
  `K/<realm>.marks.pub`. The host derives `fh` from the account, not the
  install (e.g. `HMAC(host secret, account ‖ target)`), so one account is one
  flag and one confirm per item however many phones or keys it uses, and fresh
  `fh` values minted by a script are refused (`body`/`att`). Merino still never
  learns who: the `fh` is unlinkable across items without the host's secret.
  Without a host key the realm refuses every mark (fail closed). Realms without
  `marks_attested` keep the install-derived `fh` above.
- `t` is the observation time (SPEC 5). A server refuses `t` off the realm's
  granularity, in the future, or older than the realm's offline window (7 days).
- Signature: `Ed25519(key, "merino/1\n" + c14n(envelope))`. Wire form:
  `{"env": {...}, "sig": "<base64url>"}`.
- **Envelope hash** = `sha256(c14n(envelope))`, lower-case hex. It is the
  report's permanent custody id.
- The nonce makes envelope hashes unguessable, so a hash left in the ledger
  after deletion reveals nothing about the deleted content.

### Keys

By default each report gets **its own key**, generated on the device and kept
there. Two reports from one phone are therefore unlinkable server-side, yet the
phone can still prove ownership to edit or delete either. An app may offer an
opt-in persistent pseudonym (for reputation) or an account (for recovery across
phones); both are explained to the user as linking their reports.

### Media upload

The envelope commits to each file's `sha256`, `mime` and size. After it is
accepted the client `PUT`s the bytes; the server refuses bytes that no live
envelope references, that do not hash to the committed value, or that are not
clean (SPEC 6), and bytes whose retention has ended (`media`/`expired`), so an
old photo cannot come back. Deleting an item deletes its files, after the
deletion is committed; retention also removes any file no stored item needs.

### Disclosures

Opt-in contact details for one item (for example a spotter's phone number for
the NWS) are sent separately from the envelope, never published, and signed by
the item's key: `Ed25519(key, "merino-disclose/1\n" + hash + "\n" + c14n(data))`.
They are revoked by a `delete` with scope `disclosure`, and erased with the item.

## 8. Ledger and receipts

Every accepted envelope, deletion, flag and operator action appends a ledger
entry:

```json
{"seq": 41, "prev": "<hex>", "kind": "report", "subject": "<envelope hash>", "t": 29812345, "actor": "key"}
```

`kind` is one of `report`, `path`, `polygon`, `supersede`, `delete`, `flag`,
`confirm`, `hide`, `unhide`, `expire`. `actor` is `key` (the signer of the
causing envelope), `op:<name>` (an operator), or `sys:<job>` (`sys:flags`
auto-hide, `sys:retention`). `t` is receipt time at the realm granularity. Entry hash = `sha256(c14n(entry))`; `prev` is the
previous entry's hash (64 zeros for `seq` 1). The server signs each entry hash
with its realm key — `Ed25519(realm_key, "merino-ledger/1\n" + entry_hash_bytes)` —
and returns it as a **receipt**. `python3 -m merino audit URL REALM` walks a
server's whole public ledger and checks every link and signature. A Postgres
server (`sql/merino.sql`) computes the chain in the inserting transaction but
holds no key; `merino pg-sign` re-verifies the whole chain and only then signs,
so a database dump cannot mint receipts. The ledger is public
(hashes only), and so is its head. Anyone holding a report, its receipt and the
ledger can check that the report is unaltered, was accepted at a given position,
and — if missing from the public feed — was removed by a recorded action, not
silently.

Moderation is part of custody: hiding, unhiding and deleting are ledgered with
the operator's name. Unhiding marks the item's flags as reviewed: they stop
counting towards the automatic hide, and their authors cannot flag that version
again. A delete that erases several versions appends one `delete` entry for
each; the receipt returned is the one for the version named.

## 9. What a server may keep

| Data | Kept | Never |
|---|---|---|
| Envelope + signature | Until deleted or retention ends; then also cleared from free database pages and the write-ahead log, not only unlinked | — |
| Media | Realm retention | Original (uncleaned) files |
| Ledger | Forever (hashes only) | Content |
| Rate-limit state | In memory, keyed by HMAC with a secret rotated daily and never written to disk | IPs, device ids on disk |
| Flags | sha256(install id + envelope hash), or in an attested realm (4.3a) a host HMAC of account + envelope hash, so one person's flags on different reports are unlinkable | Raw install ids, account ids |
| Accounts (opt-in) | HMAC of email / OAuth subject, report links the user chose | Plain emails used only for sign-in |
| Disclosures (opt-in contact details for an agency) | Until revoked; never in a public response | Anything the user did not type |
| Live presence (opt-in) | `town` cell sent already snapped, in memory only, 15 minutes, then dropped within a minute whether or not anyone asks; visible only to others who are sharing | History, the fix itself |
| Live tier (opt-in, realm `presence_live`, 4.8) | Display name + `block` cell sent already snapped, heading/speed rounded, or a county the person chose; in memory only, 15 minutes; visible to signed-in people of the realm | History, the fix itself, anything about hidden zones |
| Access logs | Method, path without query, status | Client IP, query strings |

A realm may also cap how many `town` presence tokens one network address holds
at once (`liftcharge`: 12), so one machine cannot fill a map with made-up people.

Submitting, changing, media, marks, presence and disclosures are each rate
limited per client address. Stopping presence never is.

## 10. Conformance

`vectors/` holds generated test vectors (c14n, Ed25519 incl. RFC 8032, grid
snaps, path and polygon reductions, media cleaning, ledger chains). The Python
engine, the Kotlin client and the Postgres functions each run against the same
files; an implementation that disagrees with a vector is wrong.

## 11. Held records (opt-in, per realm)

Some things people want to write down are not reports. An account of a death in
the family, or of something they have told nobody, is first of all for
themselves, and has to survive a lost phone. A realm may let a signed-in person
**hold** such a record on the server, and publish as much or as little of it as
they choose. This departs from principle 1, so it is a separate tier with its
own rules, and never the default for a report.

1. **Two records, not one with flags.** The held record and its **public part**
   are stored apart. The public part holds only what was published, so no
   reader, query or bug in a page can show more than that. Only the owner's
   account may read the held record; the check is made by the server.
2. **Nothing is public until its owner says so, part by part.** A new record is
   private. The public title is always written separately. Any other text is
   published only part by part, as written or in other words, with the exact
   public result shown before it is saved, because a private account names
   people and places in passing. Anything not chosen stays private, and the
   public part does not say that it exists.
3. **Tell the truth about it.** The app says that the operator of the server
   could read a held record, and how long backups keep a deleted one. It never
   calls a held record encrypted or anonymous unless it is.
4. **Place.** The held record may carry an exact spot. The public part carries
   none, or the grid cell (4.2) of the size the owner chose, `block` or
   coarser and never `exact`. Here the server does the snapping
   (`merino.held_geo`), since it holds the spot by the owner's choice.
5. **No link to the person.** The public part carries no account id, and only
   the day it was published. An owner's held records are not linked to each
   other or to their reports.
6. **Custody covers the public part only.** Publishing appends `report`, a
   change `supersede`, and withdrawing or deleting `delete`. If the public
   place changes, that is a `delete` and a new `report` (4.7). The subject is
   `sha256(c14n({t, id, nonce, body}))` (`merino.held_subject`). The nonce is
   random for each version, published beside the body and erased with it.
   Saving, changing or deleting something private appends **nothing**: the
   ledger must not show that a private record exists.
7. **Taking back is immediate and never rate limited.** Withdrawing deletes the
   public part and leaves the held record. Deleting the record deletes both.
8. **Closed practices.** The app asks people to leave out of the public part
   any teaching, ceremony or place that a community keeps to itself.

A sealed record (written before an outcome is known, opened after) is not part
of this version. It would add one ledger entry, at the owner's request, for a
hash of the held record with a nonce that the owner reveals later.
