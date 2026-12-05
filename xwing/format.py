import cbor2
import struct
from dataclasses import dataclass

MAGIC = b"AUREPKT2"
VERSION = 3
LEGACY_VERSION = 2
SUPPORTED_VERSIONS = (VERSION, LEGACY_VERSION)
SUITE_XWING_AES256GCM = 1
FLAG_SIGNED = 0x0001
MAX_HEADER_SIZE = 2 * 1024 * 1024
MAX_STANZAS = 64
MAX_AAD_ENTRIES = 64
MAX_AAD_BYTES = 4096
IMAGE_CONTEXT_AAD_KEY = "xwing_image_context_v1"
MIN_CHUNK_SIZE = 4096
MAX_CHUNK_SIZE = 1 << 20
MAX_CHUNKS = 1 << 20
DEFAULT_CHUNK_SIZE = 64 * 1024
MIN_ARGON2_MEMORY = 8192
MAX_ARGON2_MEMORY = 262144
MAX_ARGON2_TIME = 10
MAX_ARGON2_PARALLELISM = 4
MAX_ARGON2_WORK = 524288
HONEST_ARGON2_MEMORY = 65536
HONEST_ARGON2_TIME = 3
HONEST_ARGON2_PARALLELISM = 1
STANZA_XWING = 1
STANZA_PASSPHRASE = 2
SIGNER_KEY_ID_SIZE = 32
TAG_SIZE = 16
MAC_SIZE = 32
COMMITMENT_SIZE = 32
KEY_ID_SIZE = 16
NONCE_SIZE = 12


class FormatError(Exception):
    pass


class UnsupportedSuiteError(FormatError):
    pass


class AuthenticationError(Exception):
    pass


class NoRecipientError(Exception):
    pass


class SignatureError(Exception):
    pass


class AAD(dict):
    @classmethod
    def from_pairs(cls, pairs):
        result = cls()
        for item in pairs or []:
            if "=" not in item:
                raise ValueError("AAD pairs must be name=value")
            key, value = item.split("=", 1)
            if not key:
                raise ValueError("AAD key must not be empty")
            if key in result:
                raise ValueError("duplicate AAD key")
            result[key] = value
        validate_aad(result)
        return result

    def encode(self):
        return cbor2.dumps(dict(self), canonical=True)


def validate_aad(aad):
    if not isinstance(aad, dict):
        raise FormatError("aad must be a map")
    if len(aad) > MAX_AAD_ENTRIES:
        raise FormatError("too many aad entries")
    for key, value in aad.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise FormatError("aad keys and values must be strings")
        if len(key) > 128 or len(value) > 512:
            raise FormatError("aad entry too long")
        if key == IMAGE_CONTEXT_AAD_KEY:
            if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
                raise FormatError("invalid XWing image-context fingerprint")
    encoded = cbor2.dumps(dict(aad), canonical=True)
    if len(encoded) > MAX_AAD_BYTES:
        raise FormatError("aad too large")
    if cbor2.loads(encoded) != dict(aad):
        raise FormatError("noncanonical aad")
    return aad


def validate_argon2_params(memory_cost, time_cost, parallelism):
    if not MIN_ARGON2_MEMORY <= memory_cost <= MAX_ARGON2_MEMORY:
        raise FormatError("invalid argon2 memory cost")
    if not 1 <= time_cost <= MAX_ARGON2_TIME:
        raise FormatError("invalid argon2 time cost")
    if not 1 <= parallelism <= MAX_ARGON2_PARALLELISM:
        raise FormatError("invalid argon2 parallelism")
    if memory_cost * time_cost > MAX_ARGON2_WORK:
        raise FormatError("argon2 work budget exceeded")
    if (
        memory_cost != HONEST_ARGON2_MEMORY
        or time_cost != HONEST_ARGON2_TIME
        or parallelism != HONEST_ARGON2_PARALLELISM
    ):
        raise FormatError("unsupported argon2 parameters")


@dataclass
class Stanza:
    kind: int
    key_id: bytes
    kem_ct: bytes = b""
    wrap_nonce: bytes = b""
    wrapped_dek: bytes = b""
    salt: bytes = b""
    memory_cost: int = 0
    time_cost: int = 0
    parallelism: int = 0

    def describe(self):
        if self.kind == STANZA_XWING:
            return {"type": "XWing", "key_id": self.key_id.hex()}
        return {
            "type": "Argon2id",
            "key_id": self.key_id.hex(),
            "memory_cost_kib": self.memory_cost,
            "time_cost": self.time_cost,
            "parallelism": self.parallelism,
        }


@dataclass
class Header:
    version: int
    flags: int
    suite_id: int
    message_id: bytes
    commitment: bytes
    aad: dict
    stanzas: list
    header_ext: bytes
    header_mac: bytes
    chunk_size: int
    payload_len: int
    prefix: bytes = b""
    header_end: int = 0

    @property
    def signed(self):
        return bool(self.flags & FLAG_SIGNED)

    def describe(self):
        return {
            "version": self.version,
            "suite": self.suite_id,
            "flags": hex(self.flags),
            "signed": self.signed,
            "message_id": self.message_id.hex(),
            "commitment": self.commitment.hex(),
            "aad": self.aad,
            "recipients": [stanza.describe() for stanza in self.stanzas],
            "chunk_size": self.chunk_size,
            "payload_len": self.payload_len,
        }


class _Reader:
    def __init__(self, stream):
        self.stream = stream
        self.pos = 0
        self.accumulated = bytearray()

    def read(self, count, context):
        if count < 0 or count > MAX_HEADER_SIZE:
            raise FormatError("invalid length for " + context)
        data = self.stream.read(count)
        if len(data) != count:
            raise FormatError("truncated " + context)
        self.pos += count
        self.accumulated.extend(data)
        if self.pos > MAX_HEADER_SIZE + TAG_SIZE:
            raise FormatError("header too large")
        return data

    def read_u16(self, context):
        return struct.unpack(">H", self.read(2, context))[0]

    def read_u32(self, context):
        return struct.unpack(">I", self.read(4, context))[0]

    def read_u64(self, context):
        return struct.unpack(">Q", self.read(8, context))[0]

    def bytes_read(self):
        return bytes(self.accumulated)


def build_prefix(message_id, commitment, flags, aad, stanzas, chunk_size, payload_len):
    aad = validate_aad(aad)
    aad_bytes = cbor2.dumps(dict(aad), canonical=True)
    parts = [
        struct.pack(">8sHHH", MAGIC, VERSION, flags, SUITE_XWING_AES256GCM),
        message_id,
        commitment,
        struct.pack(">I", len(aad_bytes)),
        aad_bytes,
        struct.pack(">H", len(stanzas)),
    ]
    for stanza in stanzas:
        parts.append(struct.pack(">H", stanza.kind))
        parts.append(struct.pack(">I", len(stanza.key_id)))
        parts.append(stanza.key_id)
        if stanza.kind == STANZA_XWING:
            parts.append(struct.pack(">I", len(stanza.kem_ct)))
            parts.append(stanza.kem_ct)
        elif stanza.kind == STANZA_PASSPHRASE:
            parts.append(
                struct.pack(
                    ">III16s",
                    stanza.memory_cost,
                    stanza.time_cost,
                    stanza.parallelism,
                    stanza.salt,
                )
            )
        else:
            raise FormatError("unknown recipient type")
        parts.append(stanza.wrap_nonce)
        parts.append(struct.pack(">H", len(stanza.wrapped_dek)))
        parts.append(stanza.wrapped_dek)
    parts.append(struct.pack(">I", 0))
    parts.append(struct.pack(">IQ", chunk_size, payload_len))
    return b"".join(parts)


def finish_header(prefix, header_mac):
    return prefix + header_mac


def validate_layout(chunk_size, payload_len):
    if chunk_size < MIN_CHUNK_SIZE or chunk_size > MAX_CHUNK_SIZE:
        raise FormatError("invalid chunk size")
    chunk_count = 1 if payload_len == 0 else (payload_len + chunk_size - 1) // chunk_size
    if chunk_count > MAX_CHUNKS:
        raise FormatError("too many chunks")


def parse_header(stream):
    reader = _Reader(stream)
    if reader.read(8, "magic") != MAGIC:
        raise FormatError("bad magic")
    version = reader.read_u16("version")
    if version not in SUPPORTED_VERSIONS:
        raise FormatError("unsupported format version")
    flags = reader.read_u16("flags")
    if flags & ~FLAG_SIGNED:
        raise FormatError("unknown flags")
    suite_id = reader.read_u16("suite")
    if suite_id != SUITE_XWING_AES256GCM:
        raise UnsupportedSuiteError("unsupported suite")
    message_id = reader.read(32, "message id")
    commitment = reader.read(COMMITMENT_SIZE, "key commitment")
    aad_len = reader.read_u32("aad length")
    if aad_len > MAX_AAD_BYTES:
        raise FormatError("aad too large")
    aad_bytes = reader.read(aad_len, "aad")
    try:
        aad = cbor2.loads(aad_bytes)
    except Exception as error:
        raise FormatError("invalid aad encoding") from error
    aad = validate_aad(aad)
    if cbor2.dumps(dict(aad), canonical=True) != aad_bytes:
        raise FormatError("noncanonical aad")
    stanza_count = reader.read_u16("recipient count")
    if stanza_count == 0 or stanza_count > MAX_STANZAS:
        raise FormatError("invalid recipient count")
    stanzas = []
    seen_key_ids = set()
    for _ in range(stanza_count):
        kind = reader.read_u16("recipient type")
        key_id_len = reader.read_u32("key id length")
        if key_id_len != KEY_ID_SIZE:
            raise FormatError("invalid key id length")
        key_id = reader.read(key_id_len, "key id")
        if key_id in seen_key_ids:
            raise FormatError("duplicate recipient key id")
        seen_key_ids.add(key_id)
        stanza = Stanza(kind=kind, key_id=key_id)
        if kind == STANZA_XWING:
            ct_len = reader.read_u32("kem ciphertext length")
            if ct_len != 1120:
                raise FormatError("invalid X-Wing ciphertext length")
            stanza.kem_ct = reader.read(ct_len, "kem ciphertext")
        elif kind == STANZA_PASSPHRASE:
            stanza.memory_cost = reader.read_u32("argon2 memory cost")
            stanza.time_cost = reader.read_u32("argon2 time cost")
            stanza.parallelism = reader.read_u32("argon2 parallelism")
            validate_argon2_params(stanza.memory_cost, stanza.time_cost, stanza.parallelism)
            stanza.salt = reader.read(16, "argon2 salt")
        else:
            raise FormatError("unknown recipient type")
        stanza.wrap_nonce = reader.read(NONCE_SIZE, "wrap nonce")
        wrapped_len = reader.read_u16("wrapped key length")
        if wrapped_len != 48:
            raise FormatError("invalid wrapped key length")
        stanza.wrapped_dek = reader.read(wrapped_len, "wrapped key")
        stanzas.append(stanza)
    ext_len = reader.read_u32("header extension length")
    if ext_len != 0:
        raise FormatError("unknown header extension")
    chunk_size = reader.read_u32("chunk size")
    payload_len = reader.read_u64("payload length")
    validate_layout(chunk_size, payload_len)
    header_mac = reader.read(MAC_SIZE, "header mac")
    prefix = reader.bytes_read()[:-MAC_SIZE]
    return Header(
        version=version,
        flags=flags,
        suite_id=suite_id,
        message_id=message_id,
        commitment=commitment,
        aad=aad,
        stanzas=stanzas,
        header_ext=b"",
        header_mac=header_mac,
        chunk_size=chunk_size,
        payload_len=payload_len,
        prefix=prefix,
        header_end=reader.pos,
    )


def ciphertext_length(payload_len, chunk_size):
    chunk_count = 1 if payload_len == 0 else (payload_len + chunk_size - 1) // chunk_size
    return payload_len + chunk_count * TAG_SIZE


def trailer_length(signature_len):
    return SIGNER_KEY_ID_SIZE + 4 + signature_len
