"""Minimal, stdlib-only reader for OpenTimestamps detached proofs (.ots).

Supports exactly what the AlicjaLab journal and the public Bitcoin calendars use:
operations append/prepend/sha256/sha1/ripemd160/reverse/hexlify and the
"pending" and "Bitcoin block header" attestations. Anything else is reported,
never silently accepted.
"""
import hashlib
import re

MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
TAG_PENDING = bytes.fromhex("83dfe30d2ef90c8e")
TAG_BITCOIN = bytes.fromhex("0588960d73d71901")
TAG_LITECOIN = bytes.fromhex("06869a0d73d71b45")
MAX_MSG = 4096
MAX_DEPTH = 256
MAX_NODES = 20000
_URI_RE = re.compile(rb"^[A-Za-z0-9._/:-]+$")


class OtsError(ValueError):
    pass


class _Reader:
    def __init__(self, data):
        self.b = data
        self.p = 0

    def read(self, n):
        if n < 0 or self.p + n > len(self.b):
            raise OtsError("unexpected end of data")
        r = self.b[self.p:self.p + n]
        self.p += n
        return r

    def byte(self):
        return self.read(1)[0]

    def varuint(self):
        v, s = 0, 0
        while True:
            c = self.byte()
            v |= (c & 0x7F) << s
            if not c & 0x80:
                return v
            s += 7
            if s > 63:
                raise OtsError("varuint too long")

    def varbytes(self, max_len, min_len=0):
        n = self.varuint()
        if n > max_len or n < min_len:
            raise OtsError("length out of range")
        return self.read(n)


def _ripemd160(m):
    try:
        return hashlib.new("ripemd160", m).digest()
    except ValueError:  # OpenSSL 3 without legacy provider
        raise OtsError("ripemd160 not available in this Python build")


def apply_op(tag, arg, msg):
    if tag == 0xF0:
        r = msg + arg
    elif tag == 0xF1:
        r = arg + msg
    elif tag == 0x08:
        r = hashlib.sha256(msg).digest()
    elif tag == 0x02:
        r = hashlib.sha1(msg).digest()
    elif tag == 0x03:
        r = _ripemd160(msg)
    elif tag == 0xF2:
        r = msg[::-1]
    elif tag == 0xF3:
        r = msg.hex().encode()
    else:
        raise OtsError("unsupported operation 0x%02x" % tag)
    if len(r) > MAX_MSG:
        raise OtsError("operation result longer than %d bytes" % MAX_MSG)
    return r


def _parse(rd, msg, depth, out, counter):
    """Walk a serialized Timestamp; append (msg, kind, value) for each attestation."""
    if depth > MAX_DEPTH:
        raise OtsError("proof too deep")
    counter[0] += 1
    if counter[0] > MAX_NODES:
        raise OtsError("proof too large")

    def one(tag):
        if tag == 0x00:
            atag = rd.read(8)
            payload = rd.varbytes(8192)
            pr = _Reader(payload)
            if atag == TAG_BITCOIN:
                h = pr.varuint()
                kind, val = "bitcoin", h
            elif atag == TAG_PENDING:
                uri = pr.varbytes(1000)
                if not _URI_RE.match(uri):  # same rule as the site; keeps control characters out of the terminal
                    raise OtsError("bad calendar uri")
                val = uri.decode("ascii")
                kind = "pending"
            elif atag == TAG_LITECOIN:
                kind, val = "litecoin", pr.varuint()
            else:
                kind, val = "unknown", atag.hex()
                pr.p = len(payload)
            if pr.p != len(payload):
                raise OtsError("trailing bytes in attestation")
            out.append((msg, kind, val))
            return
        if tag in (0xF0, 0xF1):
            arg = rd.varbytes(MAX_MSG, 1)
        elif tag in (0x08, 0x02, 0x03, 0xF2, 0xF3):
            arg = b""
        else:
            raise OtsError("unknown operation tag 0x%02x" % tag)
        _parse(rd, apply_op(tag, arg, msg), depth + 1, out, counter)

    tag = rd.byte()
    while tag == 0xFF:
        one(rd.byte())
        tag = rd.byte()
    one(tag)


def parse_detached(data):
    """Parse a .ots file. Returns (file_digest: bytes, attestations: list[(msg, kind, value)])."""
    if len(data) > 1 << 20:
        raise OtsError("file too large")
    rd = _Reader(data)
    if rd.read(len(MAGIC)) != MAGIC:
        raise OtsError("not an OpenTimestamps proof (bad magic)")
    if rd.varuint() != 1:
        raise OtsError("unsupported .ots version")
    if rd.byte() != 0x08:
        raise OtsError("file hash is not SHA-256")
    digest = rd.read(32)
    atts = []
    _parse(rd, digest, 0, atts, [0])
    if rd.p != len(data):
        raise OtsError("trailing bytes after proof")
    return digest, atts


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def parse_header(header):
    """80-byte Bitcoin block header -> (block_hash_hex, merkle_root_internal_bytes, time)."""
    if len(header) != 80:
        raise OtsError("block header must be 80 bytes")
    return sha256d(header)[::-1].hex(), header[36:68], int.from_bytes(header[68:72], "little")
