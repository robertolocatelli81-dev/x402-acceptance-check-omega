# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Roberto Locatelli
"""A secret given to the checker does not come out of it (2026-11-28).

acceptance_check.py reads one public input, the case (a JSON file named on the command line): an accepted record,
public Ed25519 keys as JWKs, a delegation list and a JWS. A secret enters only by mistake: a private key member in
a JWK, a key or a password put where a name goes (a kid, a member name, a delegated party, a header parameter, a
payload member, a duplicate name), a private key file given as the case, a token in the environment. Counted with
grep on main at 0d5552b, the places that repeat a name or a text of the input in the receipt are 16 (reasons and
notes); the checker reads no environment variable, starts no process and opens no connection.

A canary goes into each of those inputs and is searched in everything that comes out: the receipt on standard
output, standard error, every file left in the folder, and the report check() returns. Searched raw and in hex, HEX,
decimal, base64 and base64url at each of the three offsets. An audit hook counts the processes started and the
connections opened by the command. A private key member of a JWK is refused (input_error), not ignored.

Positive control: the search finds each form, a producer that repeats a name is found, and the hook sees a process
and a connection. On 0d5552b the tests marked "fails on 0d5552b" fail.

python3 test_secrets.py   -> exit 0 iff every test passes
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import acceptance_check as ac
import ed25519_rfc8032 as ed
import test_generativi as tg

HERE = os.path.dirname(os.path.abspath(__file__))
AC = os.path.join(HERE, "acceptance_check.py")
SEED = hashlib.sha256(b"x402-acceptance-check test_secrets canary seed").digest()   # a test key, not anyone's
KEYNAME = base64.urlsafe_b64encode(SEED).decode().rstrip("=")      # 43 characters: a key where a name goes
PASSWORD = "Pw-" + KEYNAME[:30]                                     # 33 characters: a password where a name goes
ENVTOKEN = "ghp_" + base64.b32encode(hashlib.sha256(b"x402-acceptance env canary").digest()).decode()[:36]
CANARIES = (SEED, KEYNAME.encode(), PASSWORD.encode(), ENVTOKEN.encode())
HOOK = ("import runpy, sys\n"
        "log = open(sys.argv[1], 'a', encoding='utf-8')\n"
        "def hook(ev, args):\n"
        "    if ev in ('subprocess.Popen', 'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn', 'os.startfile',\n"
        "              'socket.connect', 'socket.getaddrinfo', 'socket.gethostbyname', 'urllib.Request'):\n"
        "        log.write(ev + '\\n'); log.flush()\n"
        "sys.addaudithook(hook)\n"
        "sys.argv = sys.argv[2:]\n"
        "sys.path[0] = __import__('os').path.dirname(sys.argv[0])   # as when the file is run as a command\n"
        "runpy.run_path(sys.argv[0], run_name='__main__')\n")


def forms(secret):
    out = {"raw": secret, "hex": secret.hex().encode(), "HEX": secret.hex().upper().encode(),
           "decimal": str(int.from_bytes(secret, "big")).encode()}
    for k in range(3):          # base64 of the secret inside a longer text: what depends on the secret alone, at each offset
        whole = base64.b64encode(b"\0" * k + secret + b"\0" * ((3 - (k + len(secret)) % 3) % 3))
        part = whole[(k * 8 + 5) // 6:(k + len(secret)) * 8 // 6]
        out["base64+%d" % k], out["base64url+%d" % k] = part, part.replace(b"+", b"-").replace(b"/", b"_")
    return out


def found(secret, *outputs):
    blob = b"\n".join(o if isinstance(o, bytes) else str(o).encode("utf-8", "surrogatepass") for o in outputs)
    blob += b"\n" + blob.replace(b"\\/", b"/")      # JSON may escape the slash of base64
    return sorted(n for n, f in forms(secret).items() if f in blob)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


UNDECODABLE = b"\x02" + b"\0" * 31      # y = 2: no point of the curve has it


def small_order_jwk(kid):
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64u(b"\x01" + b"\0" * 31)}   # the neutral point


def keys(*extra):
    return {"keys": [tg.jwk("iss-A", tg.PK["iss-A"]), tg.jwk("cp-A", tg.PK["cp-A"])] + list(extra)}


def signed(payload=None, header=None):
    return tg.envelope(payload=payload, header=header)


# (name, case as a JSON text, fails on 0d5552b): each one puts a canary where the checker reads a name or a value
CASES = [
    ("kid of a key with an extra member",
     tg.base_case(trust_material=keys(dict(tg.jwk(KEYNAME, tg.PK["iss-A"]), use="sig"))), True),
    ("kid of a small-order key", tg.base_case(trust_material=keys(small_order_jwk(KEYNAME))), True),
    ("duplicate kid", tg.base_case(trust_material=keys(tg.jwk(PASSWORD, tg.PK["iss-A"]),
                                                       tg.jwk(PASSWORD, tg.PK["cp-A"]))), True),
    ("name of a JWK member", tg.base_case(trust_material=keys(dict(tg.jwk("x-A", tg.PK["iss-A"]), **{KEYNAME: 1}))), True),
    ("private key member d of a JWK", tg.base_case(trust_material=keys(dict(tg.jwk("x-A", tg.PK["iss-A"]),
                                                                            d=b64u(SEED)))), False),
    ("private key member k of a JWK", tg.base_case(trust_material=keys(dict(tg.jwk("x-A", tg.PK["iss-A"]),
                                                                            k=PASSWORD))), False),
    ("unknown case member", dict(tg.base_case(), **{KEYNAME: "x"}), True),
    ("unknown accepted_record member", tg.base_case(accepted_record=dict(tg.RECORD, **{PASSWORD: "x"})), True),
    ("delegated party, list not valid", tg.base_case(delegation={KEYNAME: "cp-A"}), True),
    ("delegated party, a kid twice", tg.base_case(delegation={PASSWORD: ["cp-A", "cp-A"]}), True),
    ("member of the JWS object", tg.base_case(acceptance=dict(signed(), **{KEYNAME: "x"})), True),
    ("protected header parameter", tg.base_case(acceptance=signed(header={"alg": "EdDSA", "kid": "cp-A", KEYNAME: 1})),
     True),
    ("parameter in both headers", tg.base_case(acceptance=dict(signed(header={"alg": "EdDSA", "kid": "cp-A",
                                                                              PASSWORD: 1}), header={PASSWORD: 1})), True),
    ("payload member", tg.base_case(acceptance=signed(payload=dict(tg.PAYLOAD, **{KEYNAME: "x"}))), True),
    ("a key as the kid of the acceptance", tg.base_case(acceptance=signed(header={"alg": "EdDSA", "kid": KEYNAME})),
     False),
    ("a key as accepted_record.issuer", tg.base_case(accepted_record=dict(tg.RECORD, issuer=KEYNAME)), False),
]
TEXT_CASES = [      # cases given as text: what JSON cannot say as an object
    ("duplicate member name", '{"%s": 1, "%s": 2}' % (KEYNAME, KEYNAME), True),
    ("duplicate member name in the protected header", None, True),
    ("a private JWK given as the case", json.dumps({"kty": "OKP", "crv": "Ed25519", "d": b64u(SEED),
                                                    "x": b64u(ed.public_key(SEED))}), False),
    ("a PEM private key given as the case", "-----BEGIN PRIVATE KEY-----\n%s\n-----END PRIVATE KEY-----\n"
     % base64.b64encode(bytes.fromhex("302e020100300506032b657004220420") + SEED).decode(), False),
]


def _dup_header_case():
    h = ('{"alg": "EdDSA", "kid": "cp-A", "%s": 1, "%s": 2}' % (KEYNAME, KEYNAME)).encode()
    return json.dumps(tg.base_case(acceptance=tg.envelope(raw_header=h)))


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="acsec-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.log = os.path.join(tempfile.mkdtemp(prefix="acsec-log-"), "events.log")
        self.addCleanup(shutil.rmtree, os.path.dirname(self.log), True)

    def write(self, name, data):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return p

    def cli(self, path):
        env = dict(os.environ, X402_CANARY_TOKEN=ENVTOKEN)
        return subprocess.run([sys.executable, "-B", "-c", HOOK, self.log, AC, path], capture_output=True,
                              timeout=120, cwd=self.d, env=env)

    def left(self, inputs):
        out = []
        for base, _, names in os.walk(self.d):
            for n in names:
                p = os.path.join(base, n)
                if p not in inputs:
                    with open(p, "rb") as f:
                        out.append(f.read())
        return out

    def events(self):
        with open(self.log, encoding="utf-8") as f:
            return f.read()

    def none(self, what, *outputs):
        for c in CANARIES:
            self.assertEqual(found(c, *outputs), [], "%s: canary %s" % (what, c[:6]))


class TheSearchFinds(Base):
    """Positive control of the search, of a producer that leaks and of the audit hook."""

    def test_every_form(self):
        s = SEED
        for name, text in (("raw", b"x" + s + b"y"), ("hex", b'"' + s.hex().encode()), ("HEX", s.hex().upper().encode()),
                           ("decimal", str(int.from_bytes(s, "big")).encode()), ("base64+0", base64.b64encode(s)),
                           ("base64+1", base64.b64encode(b"{" + s + b"}")), ("base64+2", base64.b64encode(b'{"' + s)),
                           ("base64url+0", base64.urlsafe_b64encode(s)), ("base64url+1", base64.urlsafe_b64encode(b"a" + s)),
                           ("base64url+2", base64.urlsafe_b64encode(b"ab" + s + b"c"))):
            self.assertIn(name, found(s, text), name)
        self.assertEqual(found(s, b"nothing", hashlib.sha256(s).hexdigest()), [])

    def test_a_producer_that_repeats_a_name_is_found(self):
        with mock.patch.object(ac, "_named", lambda s, quoted=False: repr(s) if quoted else s, create=True):
            rep = ac.check(CASES[0][1])
        with self.assertRaises(AssertionError):
            self.none("a leak", json.dumps(rep))
        with self.assertRaises(AssertionError):
            self.none("a leak in a file", *[base64.b64encode(b"ab" + SEED)])

    def test_the_hook_sees_a_process_and_a_connection(self):
        prog = self.write("p.py", "import socket, subprocess, sys\n"
                                  "subprocess.run([sys.executable, '-c', 'pass'])\n"
                                  "s = socket.socket(); s.settimeout(1)\n"
                                  "try:\n    s.connect(('127.0.0.1', 9))\nexcept OSError:\n    pass\n")
        subprocess.run([sys.executable, "-B", "-c", HOOK, self.log, prog], capture_output=True, timeout=60)
        ev = self.events()
        self.assertIn("subprocess.Popen", ev)
        self.assertIn("socket.connect", ev)


class Canaries(Base):
    def run_case(self, name, text):
        path = self.write("case.json", text)
        p = self.cli(path)
        self.assertNotIn(b"Traceback", p.stderr, name)
        self.none(name, p.stdout, p.stderr, *self.left({path}))
        self.assertEqual(self.events(), "", name + ": a process or a connection")
        return json.loads(p.stdout)

    def test_each_case(self):
        """fails on 0d5552b: 14 of the 20 cases repeat the canary in the receipt (README, Changes)."""
        for name, case, _ in CASES:
            with self.subTest(name):
                rep = self.run_case(name, json.dumps(case))
                self.none(name + " (check)", json.dumps(ac.check(case)))
                self.assertIn(rep["result"], ac.EXIT)
        for name, text, _ in TEXT_CASES:
            with self.subTest(name):
                self.run_case(name, text if text is not None else _dup_header_case())

    def test_a_long_name_is_shown_by_its_length(self):
        rep = ac.check(CASES[0][1])
        self.assertIn("jwk_member_ignored:<a name of 43 characters>:use (RFC 7517 section 4)", rep["notes"])
        rep = ac.check(tg.base_case(trust_material=keys(dict(tg.jwk("x" * 32, tg.PK["iss-A"]), use="sig"))))
        self.assertIn("jwk_member_ignored:%s:use (RFC 7517 section 4)" % ("x" * 32), rep["notes"])
        rep = ac.check(dict(tg.base_case(), zz="x"))
        self.assertEqual(rep["reasons"], ["unknown case member(s): ['zz']"])
        names = ["n%d" % i for i in range(8)]              # several names: in order, whatever the order of the set
        rep = ac.check(dict(tg.base_case(), **{n: "x" for n in reversed(names)}))
        self.assertEqual(rep["reasons"], ["unknown case member(s): %s" % names])
        # a key that does not decode (RFC 8032 5.1.3): the note names its kid by the same rule
        undecodable = {"kty": "OKP", "crv": "Ed25519", "kid": KEYNAME, "x": b64u(UNDECODABLE)}
        self.assertEqual(ed.key_problem(UNDECODABLE) not in (None, "small-order point", "mixed-order point"), True)
        rep = ac.check(tg.base_case(trust_material=keys(undecodable)))
        self.assertEqual([n for n in rep["notes"] if n.startswith("trust_material_key_undecodable:")],
                         ["trust_material_key_undecodable:<a name of 43 characters>: " + ed.key_problem(UNDECODABLE)])
        self.none("kid of a key that does not decode", json.dumps(rep))

    def test_a_private_key_member_is_refused(self):
        """fails on 0d5552b: the key was used, the member listed in notes as ignored."""
        for m in ("d", "p", "q", "dp", "dq", "qi", "oth", "k"):      # RFC 8037 2; RFC 7518 6.2.2.1, 6.3.2, 6.4.1
            rep = ac.check(tg.base_case(trust_material=keys(dict(tg.jwk("x-A", tg.PK["iss-A"]), **{m: b64u(SEED)}))))
            self.assertEqual(rep["result"], "input_error", m)
            self.assertEqual(rep["reasons"], ["trust_material.keys[2] holds private key member(s) ['%s']: a trust "
                                              "material holds public keys only (RFC 8037 2, RFC 7518 6)" % m])

    def test_a_case_file_that_cannot_be_read(self):
        """fails on 0d5552b: the file name was repeated ("No such file or directory: '<path>'")."""
        missing = os.path.join(self.d, PASSWORD + ".json")
        p = self.cli(missing)
        self.none("missing file", p.stdout, p.stderr)
        self.assertEqual(json.loads(p.stdout)["result"], "input_error")
        self.assertEqual(json.loads(p.stdout)["reasons"], ["cannot read case: " + os.strerror(2)])   # ENOENT, the system's words
        rep = self.run_case("not UTF-8", b"\xff" + SEED)
        self.assertEqual(rep["reasons"], ["cannot read case: not UTF-8 (RFC 8259 8.1)"])


class Census(unittest.TestCase):
    """The census, fixed: the checker reads no environment variable, starts no process, opens no connection."""

    def test_no_environment_process_or_network(self):
        for name in ("acceptance_check.py", "ed25519_rfc8032.py"):
            with open(os.path.join(HERE, name), encoding="utf-8") as f:
                src = f.read()
            self.assertNotRegex(src, r"os\.environ|getenv|\bsubprocess\b|\bsocket\b|\burllib\b|\bhttp\.client\b|"
                                     r"os\.system|os\.exec|os\.spawn|os\.popen", name)
            self.assertEqual(re.findall(r"^import (\S+)", src, re.M),
                             {"acceptance_check.py": ["base64", "hashlib", "json", "os", "re", "stat", "sys",
                                                      "ed25519_rfc8032"],
                              "ed25519_rfc8032.py": ["hashlib"]}[name], name)


if __name__ == "__main__":
    unittest.main()
