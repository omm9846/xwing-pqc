import argparse
import json
import os
import re
import sys

from . import core, format as fmt, keys
from .image_context import select_random_image


def build_parser():
    parser = argparse.ArgumentParser(
        prog="xwing",
        description="XWing: hybrid post-quantum package encryption (research prototype)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="generate an X-Wing identity")
    keygen.add_argument("--kem", choices=["XWing"], default="XWing")
    keygen.add_argument("--out", required=True, help="identity JSON (seed only)")
    keygen.add_argument("--public", required=True, help="recipient public key JSON")

    sign_keygen = commands.add_parser("sign-keygen", help="generate an ML-DSA-65 signing identity")
    sign_keygen.add_argument("--sig", choices=["MLDSA65"], default="MLDSA65")
    sign_keygen.add_argument("--out", required=True)
    sign_keygen.add_argument("--public", required=True)

    encrypt = commands.add_parser("encrypt", help="encrypt a package")
    encrypt.add_argument("-r", "--recipient", action="append", default=[], help="recipient public key JSON")
    encrypt.add_argument("-p", "--passphrase", action="append", default=None, help="passphrase recipient")
    encrypt.add_argument("--passphrase-stdin", action="store_true", help="read the passphrase from stdin (mutually exclusive with -p)")
    encrypt.add_argument("--sign", help="signing identity JSON")
    encrypt.add_argument("--aad", action="append", default=[], help="extra metadata as name=value")
    encrypt.add_argument("-i", "--input", required=True)
    encrypt.add_argument("-o", "--output", required=True)
    encrypt.add_argument("--chunk-size", type=int, default=fmt.DEFAULT_CHUNK_SIZE)
    image_group = encrypt.add_mutually_exclusive_group()
    image_group.add_argument("--image-context", help="public image file used as reproducible KDF context; not an entropy source")
    image_group.add_argument("--image-context-random", metavar="DIRECTORY", help="randomly select a supported image from a local catalogue; not an entropy source")

    decrypt = commands.add_parser("decrypt", help="decrypt a package")
    decrypt.add_argument("-i", "--input", required=True)
    decrypt.add_argument("-I", "--identity", help="X-Wing identity JSON")
    decrypt.add_argument("-p", "--passphrase", help="passphrase")
    decrypt.add_argument("--passphrase-stdin", action="store_true", help="read the passphrase from stdin (mutually exclusive with -p)")
    decrypt.add_argument("--verify", help="signer public key JSON")
    decrypt.add_argument("--require-signature", action="store_true", help="reject unsigned packages")
    decrypt.add_argument("--passphrase-recipient-id", help="hex key id shown by xwing inspect; required when multiple passphrase recipients exist")
    decrypt.add_argument("--guard", action="store_true", help="screen package with the ML guard first")
    decrypt.add_argument("-o", "--output", required=True)

    inspect = commands.add_parser("inspect", help="read a package header without decrypting")
    inspect.add_argument("-i", "--input", required=True)

    guard_scan = commands.add_parser("guard-scan", help="score a package with the ML guard")
    guard_scan.add_argument("-i", "--input", required=True)

    from .ml.guard import RETRAINED_MODEL_PATH

    guard_train = commands.add_parser("guard-train", help="retrain the ML guard model")
    guard_train.add_argument(
        "--out",
        default=RETRAINED_MODEL_PATH,
        help="output path for the retrained model (never the pinned default)",
    )
    guard_train.add_argument("--samples", type=int, default=200)

    return parser


_PASSPHRASE_WARNING = "xwing: warning: command-line passphrases are visible in process listings; use --passphrase-stdin"


def _passphrase_from_stdin():
    value = sys.stdin.read()
    if value.endswith("\n"):
        value = value[:-1]
        if value.endswith("\r"):
            value = value[:-1]
    return value


def _reject_passphrase_conflict(command_line_value, stdin_requested):
    if stdin_requested and command_line_value is not None:
        raise ValueError("--passphrase-stdin cannot be combined with -p/--passphrase")


def _passphrase_recipient_id(value):
    if re.fullmatch(r"[0-9a-fA-F]{32}", value) is None:
        raise ValueError("passphrase recipient id must be exactly 32 hex characters")
    return bytes.fromhex(value)


def _run(arguments):
    if arguments.command == "keygen":
        pair = keys.KeyPair.generate()
        pair.save(arguments.out, arguments.public)
        return {"key_id": pair.key_id().hex(), "public_key_bytes": len(pair.public_bytes())}

    if arguments.command == "sign-keygen":
        pair = keys.SignKeyPair.generate()
        pair.save(arguments.out, arguments.public)
        return {"key_id": pair.key_id().hex(), "public_key_bytes": len(pair.public_bytes())}

    if arguments.command == "encrypt":
        _reject_passphrase_conflict(arguments.passphrase, arguments.passphrase_stdin)
        if arguments.passphrase:
            print(_PASSPHRASE_WARNING, file=sys.stderr)
        passphrases = [_passphrase_from_stdin()] if arguments.passphrase_stdin else list(arguments.passphrase or [])
        if not arguments.recipient and not passphrases:
            raise ValueError("at least one recipient is required")
        recipients = [core.Recipient.from_public_bytes(keys.load_recipient(path).public_bytes()) for path in arguments.recipient]
        recipients.extend(core.Recipient.from_passphrase(value) for value in passphrases)
        signer = keys.load_sign_identity(arguments.sign) if arguments.sign else None
        aad = fmt.AAD.from_pairs(arguments.aad)
        image_context_path = arguments.image_context
        selected_image = None
        if arguments.image_context_random:
            image_context_path = select_random_image(arguments.image_context_random)
            selected_image = os.path.basename(image_context_path)
        result = core.encrypt(
            input=arguments.input,
            output=arguments.output,
            recipients=recipients,
            signer=signer,
            aad=aad,
            chunk_size=arguments.chunk_size,
            image_context_path=image_context_path,
        )
        if selected_image is not None:
            result["image_context_selected"] = selected_image
        return result

    if arguments.command == "decrypt":
        _reject_passphrase_conflict(arguments.passphrase, arguments.passphrase_stdin)
        if arguments.passphrase:
            print(_PASSPHRASE_WARNING, file=sys.stderr)
        passphrase = _passphrase_from_stdin() if arguments.passphrase_stdin else arguments.passphrase
        screening = None
        if arguments.guard:
            from .ml.guard import Guard

            screening = Guard().score(arguments.input)
            if screening["rejected"]:
                raise ValueError("guard rejected package: " + ", ".join(screening["reasons"]))
        identity = keys.load_identity(arguments.identity) if arguments.identity else None
        verifier = keys.load_signer_public(arguments.verify) if arguments.verify else None
        result = core.decrypt(
            input=arguments.input,
            output=arguments.output,
            identity=identity,
            passphrase=passphrase,
            verify_public_key=verifier,
            passphrase_key_id=(_passphrase_recipient_id(arguments.passphrase_recipient_id) if arguments.passphrase_recipient_id else None),
            require_signature=arguments.require_signature,
        )
        if screening is not None:
            result["guard_risk_flagged"] = screening["risk_flagged"]
        return result

    if arguments.command == "inspect":
        return core.inspect(arguments.input)

    if arguments.command == "guard-scan":
        from .ml.guard import Guard

        return Guard().score(arguments.input)

    if arguments.command == "guard-train":
        from .ml.guard import RETRAINED_MODEL_PATH
        from .ml.train_guard import train

        return train(output=arguments.out or RETRAINED_MODEL_PATH, samples=arguments.samples)

    raise ValueError("unknown command")


def main(argv=None):
    try:
        arguments = build_parser().parse_args(argv)
        result = _run(arguments)
    except fmt.UnsupportedSuiteError:
        print("xwing: unsupported suite", file=sys.stderr)
        return 3
    except fmt.FormatError:
        print("xwing: package format error", file=sys.stderr)
        return 2
    except fmt.NoRecipientError:
        print("xwing: no matching recipient", file=sys.stderr)
        return 4
    except fmt.AuthenticationError:
        print("xwing: authentication failed", file=sys.stderr)
        return 5
    except fmt.SignatureError:
        print("xwing: signature verification failed", file=sys.stderr)
        return 6
    except (OSError, ValueError) as error:
        print("xwing: " + str(error), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    except Exception:
        print("xwing: internal error", file=sys.stderr)
        return 7
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0
