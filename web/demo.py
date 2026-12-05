import base64
import binascii
import json
import tempfile
import threading
import time
from collections import deque
from pathlib import Path

from flask import Flask, Response, abort, jsonify, request
from werkzeug.exceptions import HTTPException

from aurelion.aurelion import Recipient, format as fmt
from aurelion.aurelion import core, keys
from aurelion.aurelion.ml.guard import Guard

MAX_BODY = 512 * 1024
PUBLIC_KEY_SIZE = 1216
SEED_SIZE = 32
MAX_JSON_DEPTH = 32
RATE_LIMIT = 100
RATE_WINDOW = 60.0

app = Flask(__name__)
app.debug = False
app.config["DEBUG"] = False
app.config["PROPAGATE_EXCEPTIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = MAX_BODY

_guard_instance = None
_guard_lock = threading.Lock()
_rate_lock = threading.Lock()
_rate_hits = {}

_GENERIC_HTTP_ERRORS = {
    404: "not found",
    405: "method not allowed",
    413: "payload too large",
    415: "unsupported media type",
}


def _decode(value, size=None):
    if not isinstance(value, str):
        raise ValueError("expected a base64 string")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid base64")
    if size is not None and len(raw) != size:
        raise ValueError("invalid field length")
    return raw


def _reject_constant(_value):
    raise ValueError("non-finite JSON number")


def _object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _check_depth(value, depth=1):
    if depth > MAX_JSON_DEPTH:
        raise ValueError("JSON nesting too deep")
    if isinstance(value, dict):
        for item in value.values():
            _check_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_depth(item, depth + 1)


def _json():
    content_type = request.headers.get("Content-Type", "")
    parts = [part.strip() for part in content_type.split(";")]
    if parts[0].lower() != "application/json" or any(
        part.lower() != "charset=utf-8" for part in parts[1:]
    ):
        abort(415)
    raw = request.get_data()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("UTF-8 BOM is not allowed")
    try:
        text = raw.decode("utf-8")
        data = json.loads(
            text, object_pairs_hook=_object_pairs, parse_constant=_reject_constant
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("invalid JSON") from error
    _check_depth(data)
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    return data


def _guard():
    global _guard_instance
    if _guard_instance is None:
        with _guard_lock:
            if _guard_instance is None:
                _guard_instance = Guard()
    return _guard_instance


@app.before_request
def _rate_limit():
    address = request.remote_addr or "unknown"
    now = time.monotonic()
    with _rate_lock:
        hits = _rate_hits.setdefault(address, deque())
        while hits and now - hits[0] >= RATE_WINDOW:
            hits.popleft()
        if len(hits) >= RATE_LIMIT:
            retry_after = max(1, int(RATE_WINDOW - (now - hits[0]) + 0.999))
            return jsonify({"error": "rate limited"}), 429, {"Retry-After": str(retry_after)}
        hits.append(now)


@app.after_request
def _headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    return response


@app.errorhandler(HTTPException)
def _http_failure(error):
    message = _GENERIC_HTTP_ERRORS.get(error.code, "request failed")
    return jsonify({"error": message}), error.code


@app.errorhandler(ValueError)
@app.errorhandler(fmt.FormatError)
@app.errorhandler(fmt.AuthenticationError)
@app.errorhandler(fmt.NoRecipientError)
@app.errorhandler(fmt.SignatureError)
@app.errorhandler(fmt.UnsupportedSuiteError)
def _bad_request(_error):
    return jsonify({"error": "bad request"}), 400


@app.errorhandler(Exception)
def _unexpected(_error):
    app.logger.exception("unhandled error in request")
    return jsonify({"error": "internal server error"}), 500


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>XWing research demo</title></head><body>
<h1>XWing research demo</h1>
<p>Hybrid post-quantum package encryption: X-Wing KEM, AES-256-GCM, optional ML-DSA-65 signatures.</p>
<p><strong>Public research prototype only.</strong> No audit. All submissions are public; never send real keys or sensitive files.</p>
<p>This service never stores keys. Encryption uses a public key you supply. Decryption accepts a
seed in the request purely so the demo can be tested without server-side key custody; never send
a real private key to any web service. Use the CLI for real data.</p>
<ul>
<li>POST /encrypt &mdash; {public_key, plaintext, aad?} (base64) &rarr; package</li>
<li>POST /decrypt &mdash; {seed, package} (base64) &rarr; plaintext</li>
<li>POST /inspect &mdash; {package} (base64) &rarr; minimal unauthenticated metadata</li>
<li>POST /guard &mdash; {package} (base64) &rarr; rejection flags</li>
<li>GET /health</li>
</ul>
</body></html>"""


@app.get("/")
def index():
    return Response(PAGE, mimetype="text/html")


@app.get("/health")
def health():
    return jsonify({
        "status": "ok",
        "product": "XWing research demo",
        "warning": "public demo; treat all submissions as public",
    })


@app.post("/encrypt")
def encrypt_endpoint():
    data = _json()
    public = _decode(data.get("public_key"), PUBLIC_KEY_SIZE)
    plaintext = _decode(data.get("plaintext"))
    aad = data.get("aad")
    if aad is None:
        aad = {}
    if not isinstance(aad, dict):
        raise ValueError("aad must be an object")
    fmt.validate_aad(aad)
    with tempfile.TemporaryDirectory(prefix="xwing-web-") as directory:
        root = Path(directory)
        source = root / "input.bin"
        target = root / "package.xwing"
        source.write_bytes(plaintext)
        result = core.encrypt(
            source, target, [Recipient.from_public_bytes(public)], aad=fmt.AAD(aad)
        )
        package = target.read_bytes()
    return jsonify({
        "package": base64.b64encode(package).decode("ascii"),
        "message_id": result["message_id"],
        "payload_len": result["payload_len"],
    })


@app.post("/decrypt")
def decrypt_endpoint():
    data = _json()
    seed = _decode(data.get("seed"), SEED_SIZE)
    package = _decode(data.get("package"))
    identity = keys.KeyPair.from_seed_bytes(seed)
    with tempfile.TemporaryDirectory(prefix="xwing-web-") as directory:
        root = Path(directory)
        source = root / "package.xwing"
        target = root / "output.bin"
        source.write_bytes(package)
        result = core.decrypt(source, target, identity=identity)
        plaintext = target.read_bytes()
    response = jsonify({
        "plaintext": base64.b64encode(plaintext).decode("ascii"),
        "payload_len": len(plaintext),
        "message_id": result["message_id"],
    })
    response.headers["X-Demo-Warning"] = "demo-only seed submission; never send real keys"
    return response


@app.post("/inspect")
def inspect_endpoint():
    data = _json()
    package = _decode(data.get("package"))
    with tempfile.TemporaryDirectory(prefix="xwing-web-") as directory:
        source = Path(directory) / "package.xwing"
        source.write_bytes(package)
        details = core.inspect(source)
    return jsonify({
        "authenticated": False,
        "version": details.get("version"),
        "suite": details.get("suite"),
        "payload_len": details.get("payload_len"),
        "signed": details.get("signed"),
        "chunk_size": details.get("chunk_size"),
        "ciphertext_len": details.get("ciphertext_len"),
    })


@app.post("/guard")
def guard_endpoint():
    data = _json()
    package = _decode(data.get("package"))
    with tempfile.TemporaryDirectory(prefix="xwing-web-") as directory:
        source = Path(directory) / "package.xwing"
        source.write_bytes(package)
        result = _guard().score(source)
    return jsonify({
        "rejected": bool(result["rejected"]),
        "risk_flagged": bool(result["risk_flagged"]),
    })
