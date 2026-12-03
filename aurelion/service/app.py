import hashlib
import io
import os
import tempfile
import uuid
from pathlib import Path

from flask import Flask, Response, jsonify, request

from aurelion import KeyPair, Recipient, SignKeyPair, format as fmt
from aurelion import core
from aurelion.ml.guard import Guard

MAX_BODY = 8 * 1024 * 1024
RECIPIENTS = ["alice", "bob", "carol"]
SIGNERS = ["release", "build"]


def create_app():
    application = Flask(__name__)
    application.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024
    workspace = Path(tempfile.mkdtemp(prefix="aurelion-service-"))
    identities = {
        name: KeyPair.from_seed_bytes(hashlib.sha256(("recipient:" + name).encode()).digest())
        for name in RECIPIENTS
    }
    signers = {
        name: SignKeyPair.from_seed_bytes(hashlib.sha256(("signer:" + name).encode()).digest())
        for name in SIGNERS
    }
    guard = Guard()

    def temporary(name):
        return workspace / (uuid.uuid4().hex + "." + name)

    def failure(message, status):
        return jsonify({"error": message}), status

    @application.get("/health")
    def health():
        return jsonify({"status": "ok", "product": "aurelion", "recipients": RECIPIENTS})

    @application.post("/encrypt")
    def encrypt_endpoint():
        name = request.args.get("recipient", "")
        signer_name = request.args.get("sign", "")
        if name not in identities:
            return failure("unknown recipient", 400)
        if signer_name and signer_name not in signers:
            return failure("unknown signer", 400)
        payload = request.get_data(cache=False)
        if len(payload) > MAX_BODY:
            return failure("body too large", 413)
        source = temporary("input")
        target = temporary("aurelion")
        try:
            source.write_bytes(payload)
            core.encrypt(
                source,
                target,
                [Recipient.from_public_bytes(identities[name].public_bytes())],
                signer=signers.get(signer_name),
            )
            return Response(target.read_bytes(), content_type="application/octet-stream")
        except Exception:
            return failure("encryption failed", 400)
        finally:
            source.unlink(missing_ok=True)
            target.unlink(missing_ok=True)

    @application.post("/decrypt")
    def decrypt_endpoint():
        name = request.args.get("identity", "")
        verifier_name = request.args.get("verify", "")
        if name not in identities:
            return failure("unknown identity", 400)
        if verifier_name and verifier_name not in signers:
            return failure("unknown verifier", 400)
        payload = request.get_data(cache=False)
        if len(payload) > MAX_BODY:
            return failure("body too large", 413)
        source = temporary("aurelion")
        target = temporary("output")
        try:
            source.write_bytes(payload)
            verifier = signers[verifier_name].public_key() if verifier_name else None
            core.decrypt(
                source,
                target,
                identity=identities[name],
                verify_public_key=verifier,
            )
            return Response(target.read_bytes(), content_type="application/octet-stream")
        except fmt.SignatureError:
            return failure("signature required or invalid", 400)
        except (fmt.FormatError, fmt.AuthenticationError, fmt.NoRecipientError):
            return failure("package rejected", 400)
        except Exception:
            return failure("decryption failed", 400)
        finally:
            source.unlink(missing_ok=True)
            target.unlink(missing_ok=True)

    @application.post("/guard")
    def guard_endpoint():
        payload = request.get_data(cache=False)
        if len(payload) > MAX_BODY:
            return failure("body too large", 413)
        source = temporary("aurelion")
        try:
            source.write_bytes(payload)
            return jsonify(guard.score(source))
        except Exception:
            return failure("guard failed", 400)
        finally:
            source.unlink(missing_ok=True)

    return application


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=int(os.environ.get("PORT", 8765)), threaded=True)
