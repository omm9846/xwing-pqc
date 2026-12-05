import hashlib
import hmac
import os
import struct
import tempfile
from contextlib import contextmanager

from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

from . import format as fmt
from . import keys
from .xwing import XWingPublicKey
from .image_context import fingerprint_file as _image_context_fingerprint

SIG_DOMAIN = b"\x01" + b"xwing-sig-v1"
WRAP_INFO = b"xwing/wrap/v1"
PAYLOAD_INFO = b"xwing/payload/v1"
HEADER_INFO = b"xwing/header-mac/v1"
COMMIT_INFO = b"xwing/keycommit/v1"
IMAGE_CONTEXT_AAD_KEY = fmt.IMAGE_CONTEXT_AAD_KEY
ARGON2_MEMORY = fmt.HONEST_ARGON2_MEMORY
ARGON2_TIME = fmt.HONEST_ARGON2_TIME
ARGON2_PARALLELISM = fmt.HONEST_ARGON2_PARALLELISM
fmt.validate_argon2_params(ARGON2_MEMORY, ARGON2_TIME, ARGON2_PARALLELISM)
MLDSA65_SIGNATURE_SIZE = 3309


class Recipient:
    def __init__(self, public_key=None, passphrase=None, key_id=None):
        if (public_key is None) == (passphrase is None):
            raise ValueError("recipient needs exactly one of public_key or passphrase")
        if public_key is not None:
            self.public_key = public_key
            self.passphrase = None
            self.key_id = key_id or keys.key_id(public_key.public_bytes())
        else:
            self.public_key = None
            self.passphrase = passphrase
            self.key_id = key_id or os.urandom(fmt.KEY_ID_SIZE)

    @classmethod
    def from_public_bytes(cls, public_bytes, key_id=None):
        return cls(public_key=XWingPublicKey(public_bytes), key_id=key_id)

    @classmethod
    def from_passphrase(cls, passphrase, key_id=None):
        return cls(passphrase=passphrase, key_id=key_id)


def _hkdf(ikm, salt, info, length=32):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def _commit(dek):
    return hashlib.sha256(COMMIT_INFO + bytes(dek)).digest()


def _wipe(data):
    if isinstance(data, bytearray):
        data[:] = bytes(len(data))


def _ensure_distinct(source, destination):
    source_path = os.path.abspath(os.fspath(source))
    destination_path = os.path.abspath(os.fspath(destination))
    if source_path == destination_path:
        raise ValueError("input and output must be different files")
    if os.path.exists(source_path) and os.path.exists(destination_path):
        if os.path.samefile(source_path, destination_path):
            raise ValueError("input and output must be different files")


def _ensure_distinct_handles(source, destination):
    source_stat = os.fstat(source.fileno())
    destination_stat = os.fstat(destination.fileno())
    if (source_stat.st_dev, source_stat.st_ino) == (
        destination_stat.st_dev,
        destination_stat.st_ino,
    ):
        raise ValueError("input and output must be different files")


def _ensure_distinct_opened(source, destination_path):
    source_stat = os.fstat(source.fileno())
    try:
        destination_stat = os.stat(os.fspath(destination_path))
    except OSError:
        return
    if os.path.samestat(source_stat, destination_stat):
        raise ValueError("input and output must be different files")


@contextmanager
def _atomic_output(path):
    directory = os.path.dirname(os.path.abspath(os.fspath(path))) or "."
    descriptor, temporary = tempfile.mkstemp(prefix=".xwing-", dir=directory)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _chunk_nonce(index, final):
    return index.to_bytes(11, "big") + bytes([1 if final else 0])


def _chunk_aad(header_digest, index, payload_len, chunk_size):
    return (
        header_digest
        + index.to_bytes(8, "big")
        + payload_len.to_bytes(8, "big")
        + chunk_size.to_bytes(4, "big")
    )


def _wrap_info(stanza, version=fmt.VERSION, image_context=None):
    if version not in fmt.SUPPORTED_VERSIONS:
        raise fmt.FormatError("unsupported format version")
    if stanza.kind == fmt.STANZA_XWING:
        info = WRAP_INFO + b"X" + stanza.key_id + stanza.kem_ct
    else:
        info = WRAP_INFO + b"P" + stanza.key_id + stanza.salt
    if version == fmt.VERSION:
        info += stanza.wrap_nonce
    if image_context is not None:
        if stanza.kind != fmt.STANZA_XWING:
            raise fmt.FormatError("image context requires an X-Wing recipient")
        try:
            fingerprint = bytes.fromhex(image_context)
        except (TypeError, ValueError) as error:
            raise fmt.FormatError("invalid XWing image-context fingerprint") from error
        info += b"I" + fingerprint
    return info


def _make_stanzas(recipients, message_id, dek, image_context=None):
    stanzas = []
    for recipient in recipients:
        if recipient.public_key is not None:
            shared_secret, kem_ct = recipient.public_key.encapsulate()
            stanza = fmt.Stanza(
                kind=fmt.STANZA_XWING,
                key_id=recipient.key_id,
                kem_ct=kem_ct,
                wrap_nonce=os.urandom(fmt.NONCE_SIZE),
            )
            wrap_key = _hkdf(
                shared_secret,
                message_id,
                _wrap_info(stanza, fmt.VERSION, image_context),
            )
            _wipe(shared_secret)
        else:
            salt = os.urandom(16)
            stanza = fmt.Stanza(
                kind=fmt.STANZA_PASSPHRASE,
                key_id=recipient.key_id,
                wrap_nonce=os.urandom(fmt.NONCE_SIZE),
                salt=salt,
                memory_cost=ARGON2_MEMORY,
                time_cost=ARGON2_TIME,
                parallelism=ARGON2_PARALLELISM,
            )
            wrap_key = hash_secret_raw(
                secret=recipient.passphrase.encode("utf-8"),
                salt=salt,
                time_cost=ARGON2_TIME,
                memory_cost=ARGON2_MEMORY,
                parallelism=ARGON2_PARALLELISM,
                hash_len=32,
                type=Argon2Type.ID,
            )
        stanza.wrapped_dek = AESGCM(wrap_key).encrypt(
            stanza.wrap_nonce, bytes(dek), stanza.key_id
        )
        _wipe(wrap_key)
        stanzas.append(stanza)
    return stanzas


def encrypt(input, output, recipients, signer=None, aad=None, chunk_size=fmt.DEFAULT_CHUNK_SIZE, image_context_path=None):
    _ensure_distinct(input, output)
    recipients = list(recipients)
    if not recipients:
        raise ValueError("at least one recipient is required")
    if len(recipients) > fmt.MAX_STANZAS:
        raise ValueError("too many recipients")
    # Reject ambiguous identities before doing any expensive KEM/Argon2 work.
    recipient_ids = []
    for recipient in recipients:
        if not isinstance(recipient.key_id, bytes) or len(recipient.key_id) != fmt.KEY_ID_SIZE:
            raise ValueError("recipient key id has invalid length")
        recipient_ids.append(recipient.key_id)
    if len(set(recipient_ids)) != len(recipient_ids):
        raise ValueError("duplicate recipient key id")
    if isinstance(aad, fmt.AAD):
        aad = fmt.AAD(aad)
    elif aad is None:
        aad = fmt.AAD()
    if IMAGE_CONTEXT_AAD_KEY in aad:
        raise ValueError("reserved XWing image-context metadata key")
    image_context = (
        _image_context_fingerprint(image_context_path)
        if image_context_path is not None
        else None
    )
    if image_context is not None:
        if not any(recipient.public_key is not None for recipient in recipients):
            raise ValueError("image context requires at least one X-Wing public-key recipient")
        aad[IMAGE_CONTEXT_AAD_KEY] = image_context
    message_id = os.urandom(32)
    dek = bytearray(os.urandom(32))
    stanzas = _make_stanzas(recipients, message_id, dek, image_context)
    flags = fmt.FLAG_SIGNED if signer is not None else 0

    with open(os.fspath(input), "rb") as source:
        _ensure_distinct_opened(source, output)
        source.seek(0)
        payload_len = os.fstat(source.fileno()).st_size
        if payload_len >= 1 << 64:
            raise ValueError("input too large")
        fmt.validate_layout(chunk_size, payload_len)
        prefix = fmt.build_prefix(
            message_id, _commit(dek), flags, aad, stanzas, chunk_size, payload_len
        )
        header_mac_key = _hkdf(bytes(dek), message_id, HEADER_INFO)
        header_mac = hmac.new(header_mac_key, prefix, hashlib.sha256).digest()
        header = fmt.finish_header(prefix, header_mac)
        payload_key = _hkdf(bytes(dek), message_id, PAYLOAD_INFO)
        header_digest = hashlib.sha256(prefix).digest()
        aes = AESGCM(payload_key)
        ciphertext_hasher = hashlib.sha256()
        chunk_count = 1 if payload_len == 0 else (payload_len + chunk_size - 1) // chunk_size

        with _atomic_output(output) as destination:
            _ensure_distinct_handles(source, destination)
            destination.write(header)
            for index in range(chunk_count):
                final = index == chunk_count - 1
                plaintext_len = chunk_size if not final else payload_len - chunk_size * index
                plaintext = source.read(plaintext_len)
                if len(plaintext) != plaintext_len:
                    raise fmt.FormatError("input changed during encryption")
                ciphertext = aes.encrypt(
                    _chunk_nonce(index, final),
                    plaintext,
                    _chunk_aad(header_digest, index, payload_len, chunk_size),
                )
                destination.write(ciphertext)
                ciphertext_hasher.update(ciphertext)
            if signer is not None:
                signature = signer.sign(
                    SIG_DOMAIN + header_digest + ciphertext_hasher.digest()
                )
                destination.write(signer.key_id())
                destination.write(struct.pack(">I", len(signature)))
                destination.write(signature)

    _wipe(dek)
    _wipe(payload_key)
    _wipe(header_mac_key)
    return {
        "message_id": message_id.hex(),
        "payload_len": payload_len,
        "signed": signer is not None,
        "image_context_fingerprint": image_context,
    }


def _select_stanza(header, identity, passphrase, passphrase_key_id=None):
    if identity is not None:
        wanted = identity.key_id()
        matches = [
            stanza
            for stanza in header.stanzas
            if stanza.kind == fmt.STANZA_XWING and stanza.key_id == wanted
        ]
        if not matches:
            raise fmt.NoRecipientError("no stanza for this identity")
        return matches[0]
    if passphrase is not None:
        matches = [stanza for stanza in header.stanzas if stanza.kind == fmt.STANZA_PASSPHRASE]
        if not matches:
            raise fmt.NoRecipientError("package has no passphrase recipient")
        if passphrase_key_id is None:
            if len(matches) != 1:
                raise fmt.NoRecipientError(
                    "multiple passphrase recipients; specify a recipient key id"
                )
            return matches[0]
        matches = [stanza for stanza in matches if stanza.key_id == passphrase_key_id]
        if not matches:
            raise fmt.NoRecipientError("no passphrase recipient with that key id")
        return matches[0]
    raise fmt.NoRecipientError("an identity or passphrase is required")


def _recover_dek(header, stanza, identity, passphrase):
    if stanza.kind == fmt.STANZA_XWING:
        shared_secret = identity.private().decapsulate(stanza.kem_ct)
        wrap_key = _hkdf(
            shared_secret,
            header.message_id,
            _wrap_info(
                stanza,
                header.version,
                header.aad.get(IMAGE_CONTEXT_AAD_KEY),
            ),
        )
        _wipe(shared_secret)
    else:
        wrap_key = hash_secret_raw(
            secret=passphrase.encode("utf-8"),
            salt=stanza.salt,
            time_cost=stanza.time_cost,
            memory_cost=stanza.memory_cost,
            parallelism=stanza.parallelism,
            hash_len=32,
            type=Argon2Type.ID,
        )
    try:
        dek = AESGCM(wrap_key).decrypt(
            stanza.wrap_nonce, stanza.wrapped_dek, stanza.key_id
        )
    except InvalidTag as error:
        raise fmt.AuthenticationError("authentication failed") from error
    finally:
        _wipe(wrap_key)
    return bytearray(dek)


def decrypt(input, output, identity=None, passphrase=None, verify_public_key=None,
            passphrase_key_id=None, require_signature=False):
    _ensure_distinct(input, output)
    with open(os.fspath(input), "rb") as source:
        _ensure_distinct_opened(source, output)
        header = fmt.parse_header(source)
        if header.signed and verify_public_key is None:
            raise fmt.SignatureError("signed package requires a verifier")
        if require_signature and not header.signed:
            raise fmt.SignatureError("package signature is required")
        expected_ct_len = fmt.ciphertext_length(header.payload_len, header.chunk_size)
        expected_trailer = (
            fmt.trailer_length(MLDSA65_SIGNATURE_SIZE) if header.signed else 0
        )
        expected_size = header.header_end + expected_ct_len + expected_trailer
        actual_size = os.fstat(source.fileno()).st_size
        if actual_size != expected_size:
            raise fmt.FormatError("package length mismatch or trailing bytes")

        header_digest = hashlib.sha256(header.prefix).digest()
        ciphertext_hasher = hashlib.sha256()
        remaining = expected_ct_len
        while remaining:
            block = source.read(min(remaining, 1 << 20))
            if not block:
                raise fmt.FormatError("truncated payload")
            ciphertext_hasher.update(block)
            remaining -= len(block)

        signer_id = None
        if header.signed:
            trailer = source.read(expected_trailer)
            if len(trailer) != expected_trailer:
                raise fmt.FormatError("truncated signature trailer")
            signer_id = trailer[: fmt.SIGNER_KEY_ID_SIZE]
            signature_len = struct.unpack(">I", trailer[fmt.SIGNER_KEY_ID_SIZE : fmt.SIGNER_KEY_ID_SIZE + 4])[0]
            if signature_len != MLDSA65_SIGNATURE_SIZE:
                raise fmt.FormatError("invalid signature length")
            signature = trailer[fmt.SIGNER_KEY_ID_SIZE + 4 :]
            expected_id = keys.signer_key_id(verify_public_key.public_bytes_raw())
            if not hmac.compare_digest(expected_id, signer_id):
                raise fmt.SignatureError("signature key mismatch")
            signed = SIG_DOMAIN + header_digest + ciphertext_hasher.digest()
            try:
                verify_public_key.verify(signature, signed)
            except InvalidSignature as error:
                raise fmt.SignatureError("signature verification failed") from error

        stanza = _select_stanza(header, identity, passphrase, passphrase_key_id)
        dek = _recover_dek(header, stanza, identity, passphrase)
        if not hmac.compare_digest(_commit(dek), header.commitment):
            raise fmt.AuthenticationError("authentication failed")
        header_mac_key = _hkdf(bytes(dek), header.message_id, HEADER_INFO)
        expected_mac = hmac.new(header_mac_key, header.prefix, hashlib.sha256).digest()
        if not hmac.compare_digest(expected_mac, header.header_mac):
            raise fmt.AuthenticationError("authentication failed")

        payload_key = _hkdf(bytes(dek), header.message_id, PAYLOAD_INFO)
        aes = AESGCM(payload_key)
        chunk_count = (
            1 if header.payload_len == 0 else (header.payload_len + header.chunk_size - 1) // header.chunk_size
        )
        source.seek(header.header_end)
        with _atomic_output(output) as destination:
            _ensure_distinct_handles(source, destination)
            for index in range(chunk_count):
                final = index == chunk_count - 1
                plaintext_len = (
                    header.chunk_size if not final else header.payload_len - header.chunk_size * index
                )
                ciphertext = source.read(plaintext_len + fmt.TAG_SIZE)
                if len(ciphertext) != plaintext_len + fmt.TAG_SIZE:
                    raise fmt.FormatError("truncated payload")
                try:
                    plaintext = aes.decrypt(
                        _chunk_nonce(index, final),
                        ciphertext,
                        _chunk_aad(header_digest, index, header.payload_len, header.chunk_size),
                    )
                except InvalidTag as error:
                    raise fmt.AuthenticationError("authentication failed") from error
                destination.write(plaintext)

        _wipe(dek)
        _wipe(payload_key)
        _wipe(header_mac_key)
    return {
        "message_id": header.message_id.hex(),
        "payload_len": header.payload_len,
        "signed": header.signed,
        "image_context_fingerprint": header.aad.get(IMAGE_CONTEXT_AAD_KEY),
        "signer_key_id": signer_id.hex() if signer_id is not None else None,
        # True only when a signature was present and successfully verified.
        "verified": bool(header.signed and verify_public_key is not None),
    }


def inspect(input):
    with open(os.fspath(input), "rb") as source:
        header = fmt.parse_header(source)
        details = header.describe()
        details["header_end"] = header.header_end
        details["ciphertext_len"] = fmt.ciphertext_length(header.payload_len, header.chunk_size)
        if header.signed:
            expected_trailer = fmt.trailer_length(MLDSA65_SIGNATURE_SIZE)
            source.seek(header.header_end + details["ciphertext_len"])
            trailer = source.read(expected_trailer)
            if len(trailer) != expected_trailer:
                raise fmt.FormatError("truncated signature trailer")
            signature_len = struct.unpack(
                ">I", trailer[fmt.SIGNER_KEY_ID_SIZE : fmt.SIGNER_KEY_ID_SIZE + 4]
            )[0]
            if signature_len != MLDSA65_SIGNATURE_SIZE:
                raise fmt.FormatError("invalid signature length")
            details["signer_key_id"] = trailer[: fmt.SIGNER_KEY_ID_SIZE].hex()
            details["signature_len"] = signature_len
        return details
