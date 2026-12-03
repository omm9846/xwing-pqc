import http.client
import json
import logging
import random
import re
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

from werkzeug.serving import make_server

from service.app import create_app

HOST = "127.0.0.1"
MALFORMED_BODY = re.compile(r"seed|private|secret|[0-9a-fA-F]{40,}")
logging.getLogger("werkzeug").setLevel(logging.ERROR)


class WebCampaign:
    def __init__(self):
        self.application = create_app()
        self.application.logger.disabled = True
        self.server = make_server(HOST, 0, self.application, threaded=True)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.results = []

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def record(self, name, passed, detail=""):
        self.results.append({"name": name, "passed": bool(passed), "detail": detail})

    def call(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection(HOST, self.port, timeout=8)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        except Exception as error:
            return 0, str(error).encode("utf-8"), {}
        finally:
            connection.close()

    def raw(self, payload, read_timeout=2):
        client = socket.create_connection((HOST, self.port), timeout=5)
        try:
            client.sendall(payload)
            client.settimeout(read_timeout)
            try:
                data = client.recv(8192)
            except socket.timeout:
                data = b"TIMEOUT"
            return data
        except Exception as error:
            return str(error).encode("utf-8")
        finally:
            client.close()

    def alive(self):
        status, body, _ = self.call("GET", "/health")
        return status == 200 and b"aurelion" in body

    def check(self, name, condition, detail=""):
        self.record(name, condition and self.alive(), detail if not condition else "")

    def control_round_trip(self):
        payload = bytes(range(256)) * 40
        status, package, _ = self.call(
            "POST", "/encrypt?recipient=alice&sign=release", body=payload
        )
        self.check("control-encrypt", status == 200 and len(package) > 1200)
        if status != 200:
            return None
        status, restored, _ = self.call(
            "POST", "/decrypt?identity=alice&verify=release", body=package
        )
        self.check("control-decrypt", status == 200 and restored == payload)
        status, score, _ = self.call("POST", "/guard", body=package)
        try:
            parsed = json.loads(score)
            rejected = parsed.get("rejected")
        except Exception:
            rejected = "error"
        self.check("control-guard", status == 200 and rejected is False)
        return package

    def parameter_attacks(self, package):
        cases = {
            "unknown-recipient": ("POST", "/encrypt?recipient=root", b"x", 400),
            "traversal-recipient": ("POST", "/encrypt?recipient=../alice", b"x", 400),
            "encoded-traversal": ("POST", "/encrypt?recipient=%2e%2e%2f", b"x", 400),
            "null-byte-recipient": ("POST", "/encrypt?recipient=alice%00", b"x", 400),
            "unknown-signer": ("POST", "/encrypt?recipient=alice&sign=../release", b"x", 400),
            "unknown-identity": ("POST", "/decrypt?identity=root", package, 400),
            "invalid-utf8-param": ("POST", "/encrypt?recipient=alice&x=%ff", b"x", None),
            "get-on-encrypt": ("GET", "/encrypt?recipient=alice", None, 405),
            "put-on-decrypt": ("PUT", "/decrypt", package, 405),
            "delete-on-guard": ("DELETE", "/guard", None, 405),
        }
        for name, (method, path, body, expected) in cases.items():
            status, response, _ = self.call(method, path, body=body)
            clean = not MALFORMED_BODY.search(response.decode("utf-8", "replace"))
            passed = (status < 500) and clean and (expected is None or status == expected)
            self.check(name, passed, f"status={status}")
        self.check(
            "signed-package-without-verifier",
            self.call("POST", "/decrypt?identity=alice", body=package)[0] == 400,
        )
        self.check(
            "wrong-signer-name",
            self.call("POST", "/decrypt?identity=alice&verify=build", body=package)[0] == 400,
        )

    def body_attacks(self, package):
        huge = b"A" * (13 * 1024 * 1024)
        status, response, _ = self.call("POST", "/encrypt?recipient=alice", body=huge)
        self.check("oversized-body", status in (413, 400), f"status={status}")
        status, response, _ = self.call("POST", "/decrypt?identity=alice", body=huge)
        self.check("oversized-decrypt-body", status in (413, 400), f"status={status}")

        mutated = bytearray(package)
        mutated[46] ^= 1
        self.check(
            "http-commitment-tamper",
            self.call("POST", "/decrypt?identity=alice&verify=release", body=bytes(mutated))[0] == 400,
        )
        mutated = bytearray(package)
        mutated[-1] ^= 1
        self.check(
            "http-signature-tamper",
            self.call("POST", "/decrypt?identity=alice&verify=release", body=bytes(mutated))[0] == 400,
        )
        self.check(
            "http-garbage-package",
            self.call("POST", "/decrypt?identity=alice&verify=release", body=b"\x00\xff" * 500)[0] == 400,
        )
        self.check(
            "http-empty-package",
            self.call("POST", "/decrypt?identity=alice&verify=release", body=b"")[0] == 400,
        )

    def protocol_attacks(self):
        raw_cases = {
            "bad-method": b"BREW /health HTTP/1.1\r\nHost: x\r\n\r\n",
            "conflicting-length": (
                b"POST /health HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n"
                b"Content-Length: 3\r\n\r\nabcde"
            ),
            "chunk-smuggling": (
                b"POST /encrypt?recipient=alice HTTP/1.1\r\nHost: x\r\n"
                b"Transfer-Encoding: chunked\r\n\r\nZZ\r\nhello\r\n0\r\n\r\n"
            ),
            "negative-length": (
                b"POST /health HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n"
            ),
            "header-smuggling": (
                b"GET /health HTTP/1.1\r\nHost: x\r\nX-A: one\r\nX-A: two\r\n\r\n"
            ),
            "unterminated-request": b"POST /health HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc",
            "absolute-uri": b"GET http://evil.example/health HTTP/1.1\r\nHost: x\r\n\r\n",
            "invalid-version": b"GET /health HTTP/9.9\r\nHost: x\r\n\r\n",
        }
        for name, payload in raw_cases.items():
            response = self.raw(payload)
            head = response.split(b"\r\n", 1)[0] if response else b""
            passed = b"500" not in head and response != b"TIMEOUT"
            self.check(name, passed, head.decode("latin-1", "replace"))
        oversized_header = b"GET /health HTTP/1.1\r\nHost: x\r\nX-Big: " + b"A" * 64000 + b"\r\n\r\n"
        response = self.raw(oversized_header)
        self.check("oversized-header", b"500" not in response.split(b"\r\n", 1)[0])

    def concurrency_attacks(self, package):
        payload = b"concurrent payload" * 20
        mutated = bytearray(package)
        mutated[0] ^= 1
        tasks = []
        with ThreadPoolExecutor(max_workers=25) as pool:
            for index in range(80):
                if index % 4 == 0:
                    tasks.append(pool.submit(self.call, "POST", "/encrypt?recipient=alice", payload))
                elif index % 4 == 1:
                    tasks.append(pool.submit(self.call, "POST", "/decrypt?identity=alice&verify=release", bytes(mutated)))
                elif index % 4 == 2:
                    tasks.append(pool.submit(self.call, "POST", "/decrypt?identity=bob", package))
                else:
                    tasks.append(pool.submit(self.call, "GET", "/health"))
            outcomes = [task.result() for task in tasks]
        statuses = [status for status, _, _ in outcomes]
        self.check(
            "concurrent-mixed-traffic",
            all(status < 500 for status in statuses) and self.alive(),
            f"statuses={sorted(set(statuses))}",
        )
        leaked = any(MALFORMED_BODY.search(body.decode("utf-8", "replace")) for _, body, _ in outcomes)
        self.check("concurrent-no-secret-leak", not leaked)

    def flood(self, package, total=600):
        rng = random.Random(2718)
        original = bytearray(package)
        statuses = []
        for index in range(total):
            mutated = bytearray(original)
            mode = index % 6
            if mode == 0 and mutated:
                mutated[rng.randrange(len(mutated))] ^= 1 << rng.randrange(8)
            elif mode == 1 and mutated:
                position = rng.randrange(len(mutated))
                mutated[position] = rng.randrange(256)
            elif mode == 2:
                mutated = mutated[: rng.randrange(len(mutated))]
            elif mode == 3:
                mutated.extend(bytes(rng.randrange(256) for _ in range(rng.randrange(1, 64))))
            elif mode == 4:
                mutated[-32:] = bytes(rng.randrange(256) for _ in range(32))
            else:
                mutated = bytearray(bytes(rng.randrange(256) for _ in range(rng.randrange(0, 512))))
            status, _, _ = self.call(
                "POST", "/decrypt?identity=alice&verify=release", body=bytes(mutated)
            )
            statuses.append(status)
        self.record(
            "http-mutation-flood",
            all(status < 500 for status in statuses) and self.alive(),
            f"statuses={sorted(set(statuses))}",
        )

    def run(self):
        package = self.control_round_trip()
        if package is None:
            return {"error": "control failed"}
        self.parameter_attacks(package)
        self.body_attacks(package)
        self.protocol_attacks()
        self.concurrency_attacks(package)
        self.flood(package, total=600)
        failures = [item for item in self.results if not item["passed"]]
        return {
            "total_checks": len(self.results),
            "passed": len(self.results) - len(failures),
            "failed": len(failures),
            "failures": failures,
            "service_alive": self.alive(),
        }


if __name__ == "__main__":
    import sys

    campaign = WebCampaign()
    try:
        report = campaign.run()
    finally:
        campaign.close()
    print(json.dumps(report, indent=2, sort_keys=True))
    sys.exit(0 if report.get("failed") == 0 and report.get("service_alive") else 1)
