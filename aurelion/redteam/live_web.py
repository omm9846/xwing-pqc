import argparse
import base64
import concurrent.futures
import http.client
import json
import os
import re
import struct
import sys
import tempfile
from pathlib import Path

from aurelion import AAD, KeyPair, Recipient, SignKeyPair, encrypt
from aurelion import core, format as fmt

DEFAULT_HOST = "xwing-beta.vercel.app"
LEAK = re.compile(
    r"(C:\\Users|/tmp/|/home/|Traceback|sk_[A-Za-z0-9]|[0-9a-fA-F]{80,})",
    re.IGNORECASE,
)
B64 = lambda raw: base64.b64encode(raw).decode("ascii")


class LiveCampaign:
    def __init__(self, host, timeout=25):
        self.host = host
        self.timeout = timeout
        self.results = []

    def record(self, name, passed, detail=""):
        self.results.append({
            "name": name,
            "passed": bool(passed),
            "detail": str(detail)[:400],
        })

    def check(self, name, condition, detail=""):
        self.record(name, condition and self.alive(), detail if not condition else "")

    def call(self, method, path, body=None, content_type="application/json"):
        connection = http.client.HTTPSConnection(self.host, timeout=self.timeout)
        try:
            headers = {}
            if body is not None:
                headers["Content-Type"] = content_type
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        except Exception as error:
            return 0, str(error).encode("utf-8"), {}
        finally:
            connection.close()

    def post(self, path, obj):
        return self.call("POST", path, json.dumps(obj).encode("utf-8"))

    def alive(self):
        status, body, _ = self.call("GET", "/health")
        return status == 200 and b"research demo" in body

    def clean(self, body, extra=None):
        text = body.decode("utf-8", "replace")
        if LEAK.search(text):
            return False
        if extra and extra in text:
            return False
        return True

    def controls(self):
        status, body, headers = self.call("GET", "/health")
        self.check("live-health", status == 200 and b"research demo" in body, f"status={status}")
        for header in ("X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"):
            self.check(f"header-{header}", header.lower() in {k.lower() for k in headers})

        key = KeyPair.generate()
        message = b"LIVE WEB RED TEAM ROUND TRIP" * 3
        status, body, _ = self.post("/encrypt", {
            "public_key": B64(key.public_bytes()),
            "plaintext": B64(message),
            "aad": {"tier": "redteam"},
        })
        self.check("live-encrypt", status == 200 and self.clean(body), f"status={status}")
        if status != 200:
            return None, None, None
        package_b64 = json.loads(body)["package"]
        package = base64.b64decode(package_b64)
        self.check("package-size", len(package) > 1200, f"size={len(package)}")

        status, body, _ = self.post("/decrypt", {
            "seed": B64(key.seed()), "package": package_b64,
        })
        ok = status == 200 and base64.b64decode(json.loads(body)["plaintext"]) == message
        self.check("live-decrypt", ok, f"status={status}")
        self.check("decrypt-no-seed-echo", self.clean(body, B64(key.seed())))

        status, body, _ = self.post("/guard", {"package": package_b64})
        try:
            parsed = json.loads(body)
            ok = status == 200 and parsed.get("rejected") is False and "path" not in parsed
        except Exception:
            ok = False
        self.check("live-guard-no-leak", ok, f"status={status} body={body[:160]!r}")

        status, body, _ = self.post("/inspect", {"package": package_b64})
        try:
            parsed = json.loads(body)
            ok = status == 200 and parsed.get("authenticated") is False
        except Exception:
            ok = False
        self.check("live-inspect-unauthenticated", ok, f"status={status}")
        return key, package, package_b64

    def parameter_attacks(self, key, package, package_b64):
        cases = {
            "missing-public-key": ("/encrypt", {"plaintext": B64(b"x")}),
            "short-public-key": ("/encrypt", {"public_key": B64(b"a" * 1215), "plaintext": B64(b"x")}),
            "long-public-key": ("/encrypt", {"public_key": B64(b"a" * 1217), "plaintext": B64(b"x")}),
            "random-public-key": ("/encrypt", {"public_key": B64(os.urandom(1216)), "plaintext": B64(b"x")}),
            "low-order-x25519-key": ("/encrypt", {
                "public_key": B64(os.urandom(1184) + bytes(32)), "plaintext": B64(b"x"),
            }),
            "bad-base64": ("/encrypt", {"public_key": "!!!!", "plaintext": B64(b"x")}),
            "aad-non-string": ("/encrypt", {
                "public_key": B64(key.public_bytes()), "plaintext": B64(b"x"), "aad": {"n": 1},
            }),
            "aad-too-large": ("/encrypt", {
                "public_key": B64(key.public_bytes()), "plaintext": B64(b"x"),
                "aad": {"n": "A" * 600},
            }),
            "aad-many-entries": ("/encrypt", {
                "public_key": B64(key.public_bytes()), "plaintext": B64(b"x"),
                "aad": {f"k{i}": "v" for i in range(70)},
            }),
            "missing-seed": ("/decrypt", {"package": package_b64}),
            "short-seed": ("/decrypt", {"seed": B64(b"a" * 31), "package": package_b64}),
            "missing-package": ("/decrypt", {"seed": B64(key.seed())}),
            "empty-package": ("/decrypt", {"seed": B64(key.seed()), "package": ""}),
            "garbage-package": ("/decrypt", {"seed": B64(key.seed()), "package": B64(b"\xff\x00" * 500)}),
        }
        for name, (path, obj) in cases.items():
            status, body, _ = self.post(path, obj)
            self.check(
                name,
                400 <= status < 500 and self.clean(body),
                f"status={status} body={body[:120]!r}",
            )
        other = KeyPair.generate()
        status, body, _ = self.post("/decrypt", {
            "seed": B64(other.seed()), "package": package_b64,
        })
        self.check("wrong-seed", status == 400 and self.clean(body), f"status={status}")

    def crypto_attacks(self, key, package, package_b64):
        seed = B64(key.seed())
        with tempfile.TemporaryDirectory(prefix="xwing-live-") as directory:
            source = Path(directory) / "p.aurelion"
            for name, mutate in {
                "flip-commitment": lambda d: d[:46] + bytes([d[46] ^ 1]) + d[47:],
                "flip-magic": lambda d: bytes([d[0] ^ 1]) + d[1:],
                "flip-header-mac": lambda d: d[:-20] + bytes([d[-20] ^ 1]) + d[-19:],
                "truncate": lambda d: d[:-20],
                "append": lambda d: d + b"X" * 64,
            }.items():
                data = mutate(package)
                status, body, _ = self.post("/decrypt", {"seed": seed, "package": B64(data)})
                self.check(
                    f"live-{name}",
                    status == 400 and self.clean(body),
                    f"status={status} body={body[:120]!r}",
                )

            signer = SignKeyPair.generate()
            signed = Path(directory) / "signed.aurelion"
            plain = Path(directory) / "plain.bin"
            plain.write_bytes(b"signed package")
            encrypt(plain, signed, [Recipient.from_public_bytes(key.public_bytes())], signer=signer)
            signed_b64 = B64(signed.read_bytes())
            status, body, _ = self.post("/decrypt", {"seed": seed, "package": signed_b64})
            self.check(
                "signed-package-needs-verifier",
                status == 400 and self.clean(body),
                f"status={status}",
            )
            passphrase_pkg = Path(directory) / "pass.aurelion"
            encrypt(plain, passphrase_pkg, [Recipient.from_passphrase("live-secret")])
            status, body, _ = self.post("/decrypt", {
                "seed": seed, "package": B64(passphrase_pkg.read_bytes()),
            })
            self.check(
                "passphrase-stanza-wrong-key",
                status == 400 and self.clean(body),
                f"status={status}",
            )

    def guard_attacks(self, package, package_b64):
        for name, data in {
            "guard-garbage": B64(b"\x00\xff" * 500),
            "guard-empty": "",
            "guard-trailing": B64(package + b"X"),
        }.items():
            status, body, _ = self.post("/guard", {"package": data})
            try:
                parsed = json.loads(body)
                ok = status == 200 and "path" not in parsed
            except Exception:
                ok = False
            self.check(name, ok, f"status={status} body={body[:160]!r}")

    def body_and_protocol(self, key):
        huge = B64(b"A" * (600 * 1024))
        status, body, _ = self.post("/encrypt", {"public_key": B64(key.public_bytes()), "plaintext": huge})
        self.check("oversized-body", status in (413, 400) and self.clean(body), f"status={status}")
        for method, path, expected in [
            ("GET", "/encrypt", 405), ("PUT", "/decrypt", 405),
            ("DELETE", "/guard", 405), ("GET", "/nope", 404),
        ]:
            status, body, _ = self.call(method, path)
            self.check(f"method-{method}-{path}", status == expected and self.clean(body), f"status={status}")

    def concurrency(self, key, package_b64):
        seed = B64(key.seed())
        tasks = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            for index in range(30):
                if index % 3 == 0:
                    tasks.append(pool.submit(self.post, "/encrypt", {
                        "public_key": B64(key.public_bytes()), "plaintext": B64(b"concurrent"),
                    }))
                elif index % 3 == 1:
                    tasks.append(pool.submit(self.post, "/decrypt", {
                        "seed": seed, "package": package_b64,
                    }))
                else:
                    tasks.append(pool.submit(self.call, "GET", "/health"))
            outcomes = [task.result() for task in tasks]
        statuses = [status for status, _, _ in outcomes]
        self.check("concurrent-mixed", all(400 <= s < 500 or s == 200 for s in statuses) and self.alive(),
                   f"statuses={sorted(set(statuses))}")
        leaked = any(not self.clean(body) for _, body, _ in outcomes)
        self.check("concurrent-no-leak", not leaked)

    def run(self):
        self.check("service-alive", self.alive())
        key, package, package_b64 = self.controls()
        if key is None:
            return {"error": "control failed", "results": self.results}
        self.parameter_attacks(key, package, package_b64)
        self.crypto_attacks(key, package, package_b64)
        self.guard_attacks(package, package_b64)
        self.body_and_protocol(key)
        self.concurrency(key, package_b64)
        failures = [item for item in self.results if not item["passed"]]
        return {
            "host": self.host,
            "total_checks": len(self.results),
            "passed": len(self.results) - len(failures),
            "failed": len(failures),
            "failures": failures,
            "service_alive": self.alive(),
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description="XWing live web red-team campaign")
    parser.add_argument("--host", default=DEFAULT_HOST)
    arguments = parser.parse_args(argv)
    campaign = LiveCampaign(arguments.host)
    report = campaign.run()
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("failed") == 0 and report.get("service_alive") else 1


if __name__ == "__main__":
    sys.exit(main())
