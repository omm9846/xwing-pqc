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

SIG_DOMAIN = b"\x01" + b"aurelion-sig-v1"
WRAP_INFO = b"aurelion/wrap/v1"
PAYLOAD_INFO = b"aurelion/payload/v1"
HEADER_INFO = b"aurelion/header-mac/v1"
COMMIT_INFO = b"aurelion/keycommit/v1"
ARGON2_MEMORY = 65536
ARGON2_TIME = 3
ARGON2_PARALLELISM = 1
MLDSA65_SIGNATURE_SIZE = 3309


class Recipient:
    def __init__(self, public_key=None, passphrase=None, key_id=None):
        if (public_key is None) == (passphrase is None):
            raise ValueError("recipient needs exactly one of public_key or passphrase")
        if key_id is not None:
            if not isinstance(key_id, (bytes, bytearray)) or len(key_id) != fmt.KEY_ID_SIZE:
                raise ValueError("recipient key id must be exactly 16 bytes")
            key_id = bytes(key_id)
        if passphrase is not None:
            if not isinstance(passphrase, str) or not passphrase:
                raise ValueError("passphrase must be a non-empty string")
            if len(passphrase.encode("utf-8")) > 1024:
                raise ValueError("passphrase is too long")
        if public_key is not None:
            if key_id is not None and key_id != keys.key_id(public_key.public_bytes()):
                raise ValueError("public-key recipient id must match its key fingerprint")
            self.public_key = public_key
            self.passphrase = None
            self.key_id = key_id if key_id is not None else keys.key_id(public_key.public_bytes())
        else:
            self.public_key = None
            self.passphrase = passphrase
            self.key_id = key_id if key_id is not None else os.urandom(fmt.KEY_ID_SIZE)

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


@contextmanager
def _atomic_output(path):
    directory = os.path.dirname(os.path.abspath(os.fspath(path))) or "."
    descriptor, temporary = tempfile.mkstemp(prefix=".aurelion-", dir=directory)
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


def _wrap_info(stanza):
    if stanza.kind == fmt.STANZA_XWING:
        return WRAP_INFO + b"X" + stanza.key_id + stanza.kem_ct
    return WRAP_INFO + b"P" + stanza.key_id + stanza.salt


def _make_stanzas(recipients, message_id, dek):
    stanzas = []
    for recipient in recipients:
        if recipient.public_key is not None:
            shared_secret, kem_ct = recipient.public_key.encapsulate()
            stanza = fmt.Stanza(
                kind=fmt.STANZA_XWING,
                key_id=recipient.key_id,
                kem_ct=kem_ct,
                wrap_nonce=bytes(fmt.NONCE_SIZE),
            )
            wrap_key = _hkdf(shared_secret, message_id, _wrap_info(stanza))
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


def encrypt(input, output, recipients, signer=None, aad=None, chunk_size=fmt.DEFAULT_CHUNK_SIZE):
    _ensure_distinct(input, output)
    recipients = list(recipients)
    if not recipients:
        raise ValueError("at least one recipient is required")
    if len(recipients) > fmt.MAX_STANZAS:
        raise ValueError("too many recipients")
    recipient_ids = [recipient.key_id for recipient in recipients]
    if len(set(recipient_ids)) != len(recipient_ids):
        raise ValueError("recipient key ids must be unique")
    if isinstance(aad, fmt.AAD):
        aad = fmt.AAD(aad)
    elif aad is None:
        aad = fmt.AAD()
    message_id = os.urandom(32)
    dek = bytearray(os.urandom(32))
    stanzas = _make_stanzas(recipients, message_id, dek)
    flags = fmt.FLAG_SIGNED if signer is not None else 0
    payload_len = os.path.getsize(os.fspath(input))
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

    with open(os.fspath(input), "rb") as source:
        initial_stat = os.fstat(source.fileno())
        if initial_stat.st_size != payload_len:
            raise fmt.FormatError("input changed before encryption")
        with _atomic_output(output) as destination:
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
            if source.read(1):
                raise fmt.FormatError("input changed during encryption")
            final_stat = os.fstat(source.fileno())
            initial_identity = (
                initial_stat.st_dev, initial_stat.st_ino, initial_stat.st_size,
                initial_stat.st_mtime_ns, initial_stat.st_ctime_ns,
            )
            final_identity = (
                final_stat.st_dev, final_stat.st_ino, final_stat.st_size,
                final_stat.st_mtime_ns, final_stat.st_ctime_ns,
            )
            if final_identity != initial_identity:
                raise fmt.FormatError("input changed during encryption")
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
    return {"message_id": message_id.hex(), "payload_len": payload_len, "signed": signer is not None}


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
        if passphrase_key_id is not None:
            if not isinstance(passphrase_key_id, (bytes, bytearray)) or len(passphrase_key_id) != fmt.KEY_ID_SIZE:
                raise ValueError("passphrase recipient key id must be exactly 16 bytes")
            matches = [stanza for stanza in matches if stanza.key_id == bytes(passphrase_key_id)]
        if not matches:
            raise fmt.NoRecipientError("no matching passphrase recipient")
        if len(matches) > 1:
            raise fmt.NoRecipientError("package has multiple passphrase recipients; select one by key id")
        return matches[0]
    raise fmt.NoRecipientError("an identity or passphrase is required")


def _recover_dek(header, stanza, identity, passphrase):
    if stanza.kind == fmt.STANZA_XWING:
        shared_secret = identity.private().decapsulate(stanza.kem_ct)
        wrap_key = _hkdf(shared_secret, header.message_id, _wrap_info(stanza))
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


def decrypt(
    input, output, identity=None, passphrase=None, verify_public_key=None,
    passphrase_key_id=None,
):
    if (identity is None) == (passphrase is None):
        raise fmt.NoRecipientError("provide exactly one identity or passphrase")
    if passphrase is not None:
        if not isinstance(passphrase, str) or not passphrase:
            raise ValueError("passphrase must be a non-empty string")
        if len(passphrase.encode("utf-8")) > 1024:
            raise ValueError("passphrase is too long")
    _ensure_distinct(input, output)
    with open(os.fspath(input), "rb") as source:
        header = fmt.parse_header(source)
        if header.signed and verify_public_key is None:
            raise fmt.SignatureError("signed package requires a verifier")
        expected_ct_len = fmt.ciphertext_length(header.payload_len, header.chunk_size)
        expected_trailer = (
            fmt.trailer_length(MLDSA65_SIGNATURE_SIZE) if header.signed else 0
        )
        expected_size = header.header_end + expected_ct_len + expected_trailer
        actual_size = os.fstat(source.fileno()).st_size
        if actual_size != expected_size:
            raise fmt.FormatError("package length mismatch or trailing bytes")

        stanza = _select_stanza(header, identity, passphrase, passphrase_key_id)
        dek = _recover_dek(header, stanza, identity, passphrase)
        if not hmac.compare_digest(_commit(dek), header.commitment):
            raise fmt.AuthenticationError("authentication failed")
        header_mac_key = _hkdf(bytes(dek), header.message_id, HEADER_INFO)
        expected_mac = hmac.new(header_mac_key, header.prefix, hashlib.sha256).digest()
        if not hmac.compare_digest(expected_mac, header.header_mac):
            raise fmt.AuthenticationError("authentication failed")

        payload_key = _hkdf(bytes(dek), header.message_id, PAYLOAD_INFO)
        header_digest = hashlib.sha256(header.prefix).digest()
        aes = AESGCM(payload_key)
        ciphertext_hasher = hashlib.sha256()
        chunk_count = (
            1 if header.payload_len == 0 else (header.payload_len + header.chunk_size - 1) // header.chunk_size
        )
        signer_id = None
        with _atomic_output(output) as destination:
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
                ciphertext_hasher.update(ciphertext)
                destination.write(plaintext)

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

        _wipe(dek)
        _wipe(payload_key)
        _wipe(header_mac_key)
    return {
        "message_id": header.message_id.hex(),
        "payload_len": header.payload_len,
        "signed": header.signed,
        "signer_key_id": signer_id.hex() if signer_id is not None else None,
        "verified": header.signed,
    }


def inspect(input):
    with open(os.fspath(input), "rb") as source:
        header = fmt.parse_header(source)
        details = header.describe()
        details["header_end"] = header.header_end
        details["ciphertext_len"] = fmt.ciphertext_length(header.payload_len, header.chunk_size)
        if header.signed:
            source.seek(
                header.header_end
                + fmt.ciphertext_length(header.payload_len, header.chunk_size)
            )
            trailer = source.read(fmt.trailer_length(MLDSA65_SIGNATURE_SIZE))
            if len(trailer) < fmt.SIGNER_KEY_ID_SIZE + 4:
                raise fmt.FormatError("truncated signature trailer")
            details["signer_key_id"] = trailer[: fmt.SIGNER_KEY_ID_SIZE].hex()
            details["signature_len"] = struct.unpack(
                ">I", trailer[fmt.SIGNER_KEY_ID_SIZE : fmt.SIGNER_KEY_ID_SIZE + 4]
            )[0]
        return details
