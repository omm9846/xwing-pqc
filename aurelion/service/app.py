"""Disabled HTTP demo service.

The former demo derived recipient and signer private keys from public,
predictable strings. That made every deployment cryptographically unsafe.
The HTTP endpoints intentionally return 503 until real identity provisioning,
key custody, authentication, authorization, rate limiting and deployment
controls are implemented.
"""

def create_app():
    from flask import Flask, jsonify

    application = Flask(__name__)

    @application.get("/health")
    def health():
        return jsonify({
            "status": "disabled",
            "product": "XWing",
            "reason": "HTTP encryption service is not configured for production",
        }), 503

    def unavailable():
        return jsonify({
            "error": "service disabled",
            "message": "Use the local CLI; server-side key management is not implemented.",
        }), 503

    application.add_url_rule("/encrypt", "encrypt_disabled", unavailable, methods=["POST"])
    application.add_url_rule("/decrypt", "decrypt_disabled", unavailable, methods=["POST"])
    application.add_url_rule("/guard", "guard_disabled", unavailable, methods=["POST"])
    return application


if __name__ == "__main__":
    raise SystemExit(
        "XWing HTTP service is disabled. Do not deploy the former deterministic-key demo."
    )
