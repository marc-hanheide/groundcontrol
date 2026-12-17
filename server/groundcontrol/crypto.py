"""Pairing, key derivation and message authentication (docs/protocol.md sections 3 and 4).

The satellite has its own copy of these few functions because it must stay a single file.
tests/test_crypto.py checks that both copies agree.
"""
import base64
import hashlib
import hmac
import re
import secrets
import unicodedata

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"   # Crockford base32 without I, L, O, U
REASON_MAX = 200


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def generate_otp() -> str:
    """8 random characters (40 bits), returned without the hyphen."""
    return "".join(secrets.choice(CROCKFORD) for _ in range(8))


def format_otp(otp: str) -> str:
    return otp[:4] + "-" + otp[4:]


def normalise_otp(text: str) -> str:
    t = re.sub(r"[\s-]", "", str(text)).upper().translate(str.maketrans("OIL", "011"))
    if len(t) != 8 or any(c not in CROCKFORD for c in t):
        raise ValueError("malformed one-time password")
    return t


def derive_prk(otp: str, name: str) -> bytes:
    """PRK = scrypt(OTP, salt = "gc1|" + name, n = 2^14, r = 8, p = 1, dklen = 32)."""
    return hashlib.scrypt(otp.encode("ascii"), salt=("gc1|" + name).encode(), n=2 ** 14, r=8, p=1, dklen=32)


def hmac_bytes(key: bytes, *parts) -> bytes:
    return hmac.new(key, b"|".join(p if isinstance(p, bytes) else p.encode() for p in parts), hashlib.sha256).digest()


def pair_proof(prk: bytes, name: str, cnonce: str) -> str:
    return b64(hmac_bytes(prk, "pair", name, cnonce))


def server_proof(prk: bytes, cnonce: str, snonce: str) -> str:
    return b64(hmac_bytes(prk, "srv", cnonce, snonce))


def derive_keys(prk: bytes, cnonce: str, snonce: str, session: str):
    """Return (K_s2r, K_r2s, fingerprint).  Nonces are used in their transmitted base64 form."""
    k_s2r = hmac_bytes(prk, "s2r", cnonce, snonce, session)
    k_r2s = hmac_bytes(prk, "r2s", cnonce, snonce, session)
    return k_s2r, k_r2s, hashlib.sha256(k_s2r + k_r2s).hexdigest()[:6]


def message_mac(key: bytes, session: str, seq: int, label: str, body: bytes) -> str:
    """base64(HMAC(key, "gc1\\n" session "\\n" seq "\\n" label "\\n" body)).

    label is "METHOD /api/path" for requests and "STATUS /api/path" for relay responses.
    The path is API-relative (/v1/poll), never the proxied full path.
    """
    head = ("gc1\n%s\n%d\n%s\n" % (session, seq, label)).encode()
    return b64(hmac.new(key, head + body, hashlib.sha256).digest())


def macs_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[P^_X][^\x1b]*(?:\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b"
)


def sanitise_reason(text, limit: int = REASON_MAX) -> str:
    """Plain, single-line text of at most `limit` characters: no ANSI escapes or control characters."""
    if not isinstance(text, str):
        return ""
    text = _ANSI_RE.sub("", text)
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in "\n\r\t" or cat == "Zs" or cat in ("Zl", "Zp"):
            out.append(" ")
        elif cat in ("Cc", "Cf", "Cs", "Co", "Cn"):
            continue
        else:
            out.append(ch)
    clean = re.sub(r" +", " ", "".join(out)).strip()
    if len(clean) > limit:
        clean = clean[: limit - 1].rstrip() + "…"
    return clean
