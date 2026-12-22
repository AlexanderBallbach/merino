"""merino CLI.

    python3 -m merino serve   --db D --media M --keys K [--port 8795] [--prefix /api/merino] [--realms liftcharge,aether]
    python3 -m merino keygen  --keys K --realm R          # creates K/R.seed (0600) if missing, prints the public key
    python3 -m merino purge   --db D --media M --keys K   # retention; run daily from a timer
    python3 -m merino moderate --db D --media M --keys K HASH hide|unhide|delete OPERATOR
    python3 -m merino audit   URL REALM [--ipv4] [--pin PUB]   # fetch a server's ledger and check every link + signature
                                                          # (--ipv4: hosts with IPv6 but no v6 route hang otherwise)
    python3 -m merino pg-sign --keys K --realm R -- PSQL_ARGS...
                                                          # sign merino.ledger rows in Postgres (sql/merino.sql);
                                                          # the realm key never enters the database
    python3 -m merino pg-status --keys K --realm R [--max-age S] -- PSQL_ARGS...
                                                          # read-only health of that ledger; exit 1 if the chain is
                                                          # broken or a row has sat unsigned longer than S (3600)
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

from . import ed25519, ledger, policy, service, store
from .envelope import b64u, unb64u


def seeds(keys, realms):
    out = {}
    for r in realms:
        with open(os.path.join(keys, r + ".seed"), "rb") as f:
            out[r] = f.read()
    return out


def mark_keys(keys, realms):
    """K/<realm>.marks.pub: the host's public key for attested marks (SPEC 4.3a), one base64url line."""
    out = {}
    for r in realms:
        p = os.path.join(keys, r + ".marks.pub")
        if os.path.exists(p):
            with open(p) as f:
                k = unb64u(f.read().strip())
            if len(k) != 32:
                raise SystemExit("%s: not a 32-byte key" % p)
            out[r] = k
    return out


def server(a):
    names = a.realms.split(",")
    return store.Server(a.db, {n: policy.REALMS[n] for n in names}, seeds(a.keys, names), a.media,
                        mark_keys=mark_keys(a.keys, names))


def main(argv=None):
    p = argparse.ArgumentParser(prog="merino")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("serve", "purge", "moderate"):
        s = sub.add_parser(name)
        s.add_argument("--db", required=True)
        s.add_argument("--media", required=True)
        s.add_argument("--keys", required=True)
        s.add_argument("--realms", default="liftcharge")
        if name == "serve":
            s.add_argument("--host", default="127.0.0.1")
            s.add_argument("--port", type=int, default=8795)
            s.add_argument("--prefix", default="")
        if name == "moderate":
            s.add_argument("hash")
            s.add_argument("action", choices=["hide", "unhide", "delete"])
            s.add_argument("operator")
    k = sub.add_parser("keygen")
    k.add_argument("--keys", required=True)
    k.add_argument("--realm", required=True)
    au = sub.add_parser("audit")
    au.add_argument("url")
    au.add_argument("realm")
    au.add_argument("--ipv4", action="store_true", help="resolve the server to IPv4 only (hosts with IPv6 but no route to it hang)")
    au.add_argument("--pin", metavar="PUB", help="the realm's public key as you already know it (keygen prints it); without "
                                                 "it the audit trusts whatever key the server names")
    pg = sub.add_parser("pg-sign")
    pg.add_argument("--keys", required=True)
    pg.add_argument("--realm", required=True)
    pg.add_argument("psql", nargs="+", help="psql command line, e.g. psql -h host -U user db")
    ps = sub.add_parser("pg-status")
    ps.add_argument("--keys", required=True)
    ps.add_argument("--realm", required=True)
    ps.add_argument("--max-age", type=int, default=3600, help="seconds a row may wait for its signature")
    ps.add_argument("psql", nargs="+", help="psql command line, e.g. psql -h host -U user db")
    a = p.parse_args(argv)

    if a.cmd == "keygen":
        os.makedirs(a.keys, mode=0o700, exist_ok=True)
        path = os.path.join(a.keys, a.realm + ".seed")
        if not os.path.exists(path):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, os.urandom(32))
            os.close(fd)
        print(b64u(ed25519.public_key(open(path, "rb").read())))
    elif a.cmd == "serve":
        service.serve(server(a), a.host, a.port, a.prefix)
    elif a.cmd == "purge":
        print("expired", server(a).purge())
    elif a.cmd == "moderate":
        print(json.dumps(server(a).moderate(a.hash, a.action, a.operator)))
    elif a.cmd == "audit":
        base = a.url.rstrip("/")
        if a.ipv4:
            import socket
            _gai = socket.getaddrinfo
            socket.getaddrinfo = lambda h, p, f=0, *r, **k: _gai(h, p, socket.AF_INET, *r, **k)

        def fetch(url):   # a named User-Agent: CDNs (Cloudflare) answer the default "Python-urllib" with 403
            req = urllib.request.Request(url, headers={"User-Agent": "merino-audit/1"})
            return json.load(urllib.request.urlopen(req, timeout=30))
        head = fetch("%s/v1/%s/head" % (base, a.realm))
        if a.pin and head["pub"] != a.pin:
            print("KEY MISMATCH: the server signs with", head["pub"])
            return 1
        pub, start, prev, n = unb64u(head["pub"]), 1, ledger.ZERO, 0
        while True:
            rows = fetch("%s/v1/%s/ledger?start=%d" % (base, a.realm, start))["entries"]
            if not rows:
                break
            if rows[0]["entry"]["seq"] != start or not ledger.verify_chain(pub, rows, prev):
                print("BROKEN near seq", start)
                return 1
            prev, start, n = rows[-1]["hash"], rows[-1]["entry"]["seq"] + 1, n + len(rows)
        ok = head["head"] is None and n == 0 or head["head"]["hash"] == prev
        print("ok" if ok else "HEAD MISMATCH", n, "entries, head", prev)
        return 0 if ok else 1
    elif a.cmd == "pg-sign":
        return pg_sign(a)
    elif a.cmd == "pg-status":
        return pg_status(a)


def pg_rows(a):
    """(psql runner, this realm's quoted name, its ledger rows in seq order)."""
    def psql(sql):
        r = subprocess.run(a.psql + ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1"], input=sql, text=True,
                           capture_output=True)
        if r.returncode:
            sys.exit(r.stderr.strip())
        return r.stdout

    lit = "'" + a.realm.replace("'", "''") + "'"
    out = psql("set default_transaction_read_only=on;\n"
               "select coalesce(json_agg(json_build_object('seq',seq,'prev',prev,'kind',kind,'subject',subject,"
               "'t',t,'actor',actor,'hash',hash,'sig',sig) order by seq), '[]') from merino.ledger where realm=%s;" % lit)
    return psql, lit, json.loads(out)


def pg_check(pub, rows):
    """Re-hash and link every row from seq 1. Returns (unsigned rows, None) or (None, what is wrong)."""
    prev, unsigned = ledger.ZERO, []
    for i, r in enumerate(rows):
        e = {k: r[k] for k in ("seq", "prev", "kind", "subject", "t", "actor")}
        if e["seq"] != i + 1 or e["prev"] != prev or ledger.entry_hash(e) != r["hash"]:
            return None, "chain broken at seq %d" % e["seq"]
        if r["sig"] is None:
            unsigned.append(r)
        elif not ledger.verify_receipt(pub, {"entry": e, "hash": r["hash"], "sig": r["sig"]}):
            return None, "bad existing signature at seq %d" % e["seq"]
        prev = r["hash"]
    return unsigned, None


def pg_verdict(realm, rows, unsigned, max_age, now):
    """One-line status + exit code. The oldest unsigned row shows the signer has stopped, a quiet ledger does not."""
    if not rows:
        return "ok %s: 0 rows, nothing to sign yet" % realm, 0
    line = "%s: %d rows, head %s, %d unsigned" % (realm, len(rows), rows[-1]["hash"][:12], len(unsigned))
    if unsigned:   # ledger t is unix minutes (SPEC 5), floored to the realm's granularity, so age reads high by up to that
        age = now - unsigned[0]["t"] * 60
        line += ", oldest %d s" % age
        if age > max_age:
            return "STALE " + line, 1
    return "ok " + line, 0


def pg_status(a):
    """Read-only: nothing here writes, and the seed is only used for its public key."""
    pub = ed25519.public_key(seeds(a.keys, [a.realm])[a.realm])
    _, _, rows = pg_rows(a)
    unsigned, err = pg_check(pub, rows)
    if err:
        print("BROKEN", a.realm + ":", err)
        return 1
    line, rc = pg_verdict(a.realm, rows, unsigned, a.max_age, int(time.time()))
    print(line)
    return rc


def pg_sign(a):
    """Sign unsigned merino.ledger rows. Every row from seq 1 is re-hashed and its link checked first, so a
    tampered or forked chain is refused rather than signed: a signature then vouches for the whole history."""
    seed = seeds(a.keys, [a.realm])[a.realm]
    psql, lit, rows = pg_rows(a)
    unsigned, err = pg_check(ed25519.public_key(seed), rows)
    if err:
        print("REFUSED:", err)
        return 1
    todo = [(r["seq"], b64u(ed25519.sign(seed, b"merino-ledger/1\n" + bytes.fromhex(r["hash"])))) for r in unsigned]
    if todo:
        psql("begin;\n" + "".join("update merino.ledger set sig='%s' where realm=%s and seq=%d and sig is null;\n"
                                   % (sig, lit, seq) for seq, sig in todo) + "commit;\n")
    print("signed", len(todo))
    return 0


if __name__ == "__main__":
    sys.exit(main())
