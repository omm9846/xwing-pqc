"""Adversarial checks for the intentionally disabled XWing HTTP demo.

This suite verifies that the former unsafe demo surface stays unavailable.
It does not claim to test a production web server or a production API.
"""
import json
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor

from werkzeug.serving import make_server

from service.app import create_app

HOST = "127.0.0.1"
SENSITIVE = re.compile(rb"private|secret|seed|BEGIN [A-Z ]+ KEY|[0-9a-fA-F]{96,}", re.I)
ENDPOINTS = ("/encrypt", "/decrypt", "/guard")
logging.getLogger("werkzeug").setLevel(logging.ERROR)


class DisabledServiceCampaign:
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

    def call(self, method, path, body=None, headers=None):
        import http.client

        connection = http.client.HTTPConnection(HOST, self.port, timeout=8)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        except Exception as error:
            return 0, str(error).encode("utf-8"), {}
        finally:
            connection.close()

    def record(self, name, passed, detail=""):
        self.results.append({"name": name, "passed": bool(passed), "detail": detail})

    def no_leak(self, body):
        return not SENSITIVE.search(body)

    def health_is_disabled(self):
        status, body, headers = self.call("GET", "/health")
        try:
            parsed = json.loads(body)
        except Exception:
            parsed = {}
        ok = (
            status == 503
            and parsed.get("status") == "disabled"
            and parsed.get("product") == "XWing"
            and self.no_leak(body)
            and "application/json" in headers.get("Content-Type", "")
        )
        self.record("health-explicitly-disabled", ok, f"status={status}")
        return ok

    def endpoint_rejection(self):
        sentinels = [
            b"",
            b"not-json",
            b"\x00\xff" * 128,
            b"XWING_PRIVATE_SECRET_SENTINEL",
            b"A" * (1024 * 1024),
        ]
        for path in ENDPOINTS:
            for index, payload in enumerate(sentinels):
                status, body, headers = self.call(
                    "POST",
                    path,
                    body=payload,
                    headers={"Content-Type": "application/octet-stream"},
                )
                ok = (
                    status == 503
                    and self.no_leak(body)
                    and b"XWING_PRIVATE_SECRET_SENTINEL" not in body
                    and b"service disabled" in body
                    and "application/json" in headers.get("Content-Type", "")
                )
                self.record(f"{path}-payload-{index}-rejected", ok, f"status={status}")

    def method_and_route_checks(self):
        for path in ENDPOINTS:
            status, body, _ = self.call("GET", path)
            self.record(f"{path}-wrong-method", status == 405 and self.no_leak(body), f"status={status}")
        status, body, _ = self.call("GET", "/not-a-route")
        self.record("unknown-route", status == 404 and self.no_leak(body), f"status={status}")
        status, body, _ = self.call("POST", "/../health", body=b"")
        self.record("path-normalisation", status in (400, 404, 405, 503) and self.no_leak(body), f"status={status}")

    def concurrency_checks(self):
        jobs = []
        with ThreadPoolExecutor(max_workers=20) as pool:
            for index in range(60):
                path = ENDPOINTS[index % len(ENDPOINTS)]
                payload = f"request-{index}-XWING_PRIVATE_SENTINEL".encode()
                jobs.append(pool.submit(self.call, "POST", path, payload))
            outcomes = [job.result() for job in jobs]
        statuses = [status for status, _, _ in outcomes]
        bodies = [body for _, body, _ in outcomes]
        ok = (
            all(status == 503 for status in statuses)
            and all(self.no_leak(body) for body in bodies)
            and all(b"XWING_PRIVATE_SENTINEL" not in body for body in bodies)
        )
        self.record("concurrent-disabled-endpoints", ok, f"statuses={sorted(set(statuses))}")

    def run(self):
        self.health_is_disabled()
        self.endpoint_rejection()
        self.method_and_route_checks()
        self.concurrency_checks()
        failures = [item for item in self.results if not item["passed"]]
        return {
            "total_checks": len(self.results),
            "passed": len(self.results) - len(failures),
            "failed": len(failures),
            "failures": failures,
            "service_disabled": True,
        }


if __name__ == "__main__":
    import sys

    campaign = DisabledServiceCampaign()
    try:
        report = campaign.run()
    finally:
        campaign.close()
    print(json.dumps(report, indent=2, sort_keys=True))
    sys.exit(0 if report["failed"] == 0 else 1)
