import argparse
import json
import os
import sys
from getpass import getpass

from . import core, format as fmt, keys


def build_parser():
    parser = argparse.ArgumentParser(
        prog="aurelion",
        description="AURELION: hybrid post-quantum package encryption, research-grade",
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
    encrypt.add_argument(
        "-p", "--passphrase", action="count", default=0,
        help="add a passphrase recipient (the passphrase is prompted securely)",
    )
    encrypt.add_argument("--sign", help="signing identity JSON")
    encrypt.add_argument("--aad", action="append", default=[], help="extra metadata as name=value")
    encrypt.add_argument("-i", "--input", required=True)
    encrypt.add_argument("-o", "--output", required=True)
    encrypt.add_argument("--chunk-size", type=int, default=fmt.DEFAULT_CHUNK_SIZE)

    decrypt = commands.add_parser("decrypt", help="decrypt a package")
    decrypt.add_argument("-i", "--input", required=True)
    decrypt.add_argument("-I", "--identity", help="X-Wing identity JSON")
    decrypt.add_argument(
        "-p", "--passphrase", action="store_true",
        help="prompt for a passphrase recipient",
    )
    decrypt.add_argument(
        "--passphrase-recipient-id",
        help="16-byte recipient key ID in hexadecimal (for packages with multiple passphrases)",
    )
    decrypt.add_argument("--verify", help="signer public key JSON")
    decrypt.add_argument("--guard", action="store_true", help="screen package with the ML guard first")
    decrypt.add_argument("-o", "--output", required=True)

    inspect = commands.add_parser("inspect", help="read a package header without decrypting")
    inspect.add_argument("-i", "--input", required=True)

    guard_scan = commands.add_parser("guard-scan", help="score a package with the ML guard")
    guard_scan.add_argument("-i", "--input", required=True)
    guard_scan.add_argument("--model")

    guard_train = commands.add_parser("guard-train", help="retrain the ML guard model")
    guard_train.add_argument("--out")
    guard_train.add_argument("--samples", type=int, default=200)

    return parser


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
        if not arguments.recipient and not arguments.passphrase:
            raise ValueError("at least one recipient is required")
        recipients = [core.Recipient.from_public_bytes(keys.load_recipient(path).public_bytes()) for path in arguments.recipient]
        for index in range(arguments.passphrase):
            value = getpass(f"Passphrase recipient {index + 1}: ")
            recipients.append(core.Recipient.from_passphrase(value))
        signer = keys.load_sign_identity(arguments.sign) if arguments.sign else None
        aad = fmt.AAD.from_pairs(arguments.aad)
        return core.encrypt(
            input=arguments.input,
            output=arguments.output,
            recipients=recipients,
            signer=signer,
            aad=aad,
            chunk_size=arguments.chunk_size,
        )

    if arguments.command == "decrypt":
        if arguments.guard:
            from .ml.guard import Guard

            screening = Guard().score(arguments.input)
            if screening["rejected"]:
                raise ValueError("guard rejected package: " + ", ".join(screening["reasons"]))
        identity = keys.load_identity(arguments.identity) if arguments.identity else None
        passphrase = getpass("Package passphrase: ") if arguments.passphrase else None
        passphrase_key_id = (
            bytes.fromhex(arguments.passphrase_recipient_id)
            if arguments.passphrase_recipient_id else None
        )
        verifier = keys.load_signer_public(arguments.verify) if arguments.verify else None
        return core.decrypt(
            input=arguments.input,
            output=arguments.output,
            identity=identity,
            passphrase=passphrase,
            verify_public_key=verifier,
            passphrase_key_id=passphrase_key_id,
        )

    if arguments.command == "inspect":
        return core.inspect(arguments.input)

    if arguments.command == "guard-scan":
        from .ml.guard import Guard

        return Guard(model_path=arguments.model).score(arguments.input)

    if arguments.command == "guard-train":
        from .ml.guard import DEFAULT_MODEL_PATH
        from .ml.train_guard import train

        return train(output=arguments.out or DEFAULT_MODEL_PATH, samples=arguments.samples)

    raise ValueError("unknown command")


def main(argv=None):
    arguments = build_parser().parse_args(argv)
    try:
        result = _run(arguments)
    except fmt.UnsupportedSuiteError:
        print("aurelion: unsupported suite", file=sys.stderr)
        return 3
    except fmt.FormatError:
        print("aurelion: package format error", file=sys.stderr)
        return 2
    except fmt.NoRecipientError:
        print("aurelion: no matching recipient", file=sys.stderr)
        return 4
    except fmt.AuthenticationError:
        print("aurelion: authentication failed", file=sys.stderr)
        return 5
    except fmt.SignatureError:
        print("aurelion: signature verification failed", file=sys.stderr)
        return 6
    except (OSError, ValueError) as error:
        print("aurelion: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0
