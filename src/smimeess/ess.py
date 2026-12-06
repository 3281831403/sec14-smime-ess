"""S/MIME signed attributes and the ESS signing certificate attribute.

A signed message carries its content, four signed attributes, a signature record
and the signer certificate.  The attributes are rendered in their canonical
sorted form before anything is hashed, the message digest binds the content, the
signing certificate attribute binds the certificate bytes, and the signature
binds the canonical attributes and the digest.  The walk is parse, canonical,
digest, cert, policy, signature and emit; a refusal stops at its own stage,
keeps the stages already walked and publishes nothing.
"""

from __future__ import annotations

import calendar
import datetime
import hashlib
import hmac
import re

ERROR = "invalid signed message"
STAGES = ("parse", "canonical", "digest", "cert", "policy", "signature", "emit")
ATTRS = ("contentType", "messageDigest", "signingTime", "signingCertificateV2")
ALGS = ("rsa-pss-sha256", "ecdsa-sha256", "rsa-pkcs1-sha256")
HEX_PATTERN = re.compile(r"[0-9a-f]+")
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")
MAX_RECORD = 8192


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit)
    if len(text) % 2 or not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def _utc(value):
    text = _text(value, 40)
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        parsed = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    return calendar.timegm(parsed.timetuple())


def build_transcript(messages):
    """Hash the transcript with a four byte length per message."""
    if not isinstance(messages, (list, tuple)) or not messages:
        raise ValueError(ERROR)
    buffer = bytearray()
    for message in messages:
        raw = _text(message, MAX_RECORD).encode("ascii")
        buffer += len(raw).to_bytes(4, "big")
        buffer += raw
    return hashlib.sha256(bytes(buffer)).hexdigest()


def parse_attrs(text):
    """Decode the signed attributes, keeping their written values."""
    body = _text(text, MAX_RECORD)
    fields = {}
    for chunk in body.split(";"):
        name, sep, value = chunk.partition("=")
        if not sep or not value:
            raise ValueError(ERROR)
        if name not in ATTRS or name in fields:
            raise ValueError(ERROR)
        fields[name] = value
    if len(fields) != len(ATTRS):
        raise ValueError(ERROR)
    if not NAME_PATTERN.fullmatch(fields["contentType"]):
        raise ValueError(ERROR)
    for name in ("messageDigest", "signingCertificateV2"):
        digest = _hex(fields[name], 64)
        if len(digest) != 64:
            raise ValueError(ERROR)
    _utc(fields["signingTime"])
    return dict(fields)


def canonical_attrs(attrs):
    """Render the attributes in their canonical sorted form."""
    return "|".join("%s=%s" % (name, attrs[name]) for name in sorted(attrs))


def message_digest(message):
    """Hash the decoded content bytes."""
    return hashlib.sha256(bytes.fromhex(_hex(message, 4096))).hexdigest()


def parse_cert(text):
    """Decode the certificate record."""
    body = _text(text, MAX_RECORD)
    name, sep, value = body.partition("|")
    if not sep or name != "cert":
        raise ValueError(ERROR)
    fields = {}
    for part in value.split("|"):
        key, eq, item = part.partition("=")
        if not eq or not item or key in fields:
            raise ValueError(ERROR)
        if key != "der":
            raise ValueError(ERROR)
        fields[key] = item
    der = _hex(fields.get("der", ""), 512)
    if len(der) < 16:
        raise ValueError(ERROR)
    return {"der": der}


def parse_signature(text):
    """Decode the signature record."""
    body = _text(text, MAX_RECORD)
    fields = {}
    for chunk in body.split(";"):
        name, sep, value = chunk.partition("=")
        if not sep or not value or name in fields:
            raise ValueError(ERROR)
        if name not in ("alg", "value"):
            raise ValueError(ERROR)
        fields[name] = value
    if len(fields) != 2:
        raise ValueError(ERROR)
    value = _hex(fields["value"], 128)
    if len(value) != 32:
        raise ValueError(ERROR)
    return {"alg": fields["alg"], "value": value}


def verify_digest(message, expected):
    """Check the message digest over the whole value."""
    computed = message_digest(message)
    if len(expected) != len(computed) or not hmac.compare_digest(computed, expected):
        raise ValueError(ERROR)
    return {"state": "ok", "reason": "", "digest": computed}


def verify_certificate(cert, declared):
    """Check the essential certificate hash the attribute declares."""
    computed = hashlib.sha256(bytes.fromhex(cert["der"])).hexdigest()
    if len(declared) != len(computed) or not hmac.compare_digest(computed, declared):
        raise ValueError(ERROR)
    return {"state": "ok", "reason": "", "hash": computed}


def verify_signature(signature, canonical, digest, secret, policy):
    """Check the algorithm allowlist and the signature over both parts."""
    result = {"state": "rejected", "reason": "", "alg": "", "value": ""}
    permitted = tuple(policy.get("allowed_algs") or ())
    if not permitted or signature["alg"] not in permitted:
        result["reason"] = "alg_not_permitted"
        return result
    key = bytes.fromhex(_hex(secret, 128))
    expected = hmac.new(
        key,
        bytes.fromhex(build_transcript([canonical, digest])),
        hashlib.sha256,
    ).hexdigest()[:32]
    if len(signature["value"]) != len(expected) or not hmac.compare_digest(
        signature["value"], expected
    ):
        result["reason"] = "bad_signature"
        return result
    result.update(state="ok", alg=signature["alg"], value=signature["value"])
    return result


def _reject(result, stage, reason):
    result.update(
        state="rejected",
        stage=stage,
        reason=reason,
        stages=list(STAGES[: STAGES.index(stage) + 1]),
        canonical="",
        digest="",
        cert_hash="",
        alg="",
    )
    return result


def process_signed(message, attrs_text, cert_text, signature_text, secret, policy, now):
    """Walk parse, canonical, digest, cert, policy, signature and emit."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "canonical": "",
        "digest": "",
        "cert_hash": "",
        "alg": "",
    }
    try:
        attrs = parse_attrs(attrs_text)
        cert = parse_cert(cert_text)
        signature = parse_signature(signature_text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_message")
    canonical = canonical_attrs(attrs)
    try:
        checked = verify_digest(message, attrs["messageDigest"])
    except (TypeError, ValueError):
        return _reject(result, "digest", "digest_mismatch")
    try:
        certificate = verify_certificate(cert, attrs["signingCertificateV2"])
    except (TypeError, ValueError):
        return _reject(result, "cert", "cert_hash_mismatch")
    moment = _utc(now)
    signed_at = _utc(attrs["signingTime"])
    if attrs["contentType"] != "id-data":
        return _reject(result, "policy", "content_type_not_permitted")
    age = abs(moment - signed_at)
    if age > int(policy.get("max_age", 3600)):
        return _reject(result, "policy", "signing_time_out_of_window")
    checked_signature = verify_signature(signature, canonical, checked["digest"], secret, policy)
    if checked_signature["state"] != "ok":
        return _reject(result, "signature", checked_signature["reason"])
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        canonical=canonical,
        digest=checked["digest"],
        cert_hash=certificate["hash"],
        alg=checked_signature["alg"],
    )
    return result