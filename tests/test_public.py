"""Public smoke tests for S/MIME ESS signed attributes."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from smimeess import (
    STAGES,
    canonical_attrs,
    message_digest,
    parse_attrs,
    parse_cert,
    parse_signature,
    process_signed,
    verify_certificate,
    verify_digest,
    verify_signature,
)

MESSAGE = "deadbeefcafe"
DIGEST = hashlib.sha256(bytes.fromhex(MESSAGE)).hexdigest()
DER = "ab" * 16
CERT_HASH = hashlib.sha256(bytes.fromhex(DER)).hexdigest()
CERT = "cert|der=%s" % DER
SECRET = "7c" * 32
NOW = "2026-06-01T00:10:00Z"
STAMP = "2026-06-01T00:00:00Z"
POLICY = {"max_age": 3600, "allowed_algs": ("rsa-pss-sha256", "ecdsa-sha256")}
ATTRS = (
    "contentType=id-data;messageDigest=%s;signingTime=%s;signingCertificateV2=%s"
    % (DIGEST, STAMP, CERT_HASH)
)
CANON = "contentType=id-data|messageDigest=%s|signingCertificateV2=%s|signingTime=%s" % (
    DIGEST,
    CERT_HASH,
    STAMP,
)


def framing(*messages: str) -> str:
    buffer = bytearray()
    for message in messages:
        raw = message.encode("ascii")
        buffer += len(raw).to_bytes(4, "big")
        buffer += raw
    return hashlib.sha256(bytes(buffer)).hexdigest()


def value_for(canonical: str, digest: str = DIGEST, secret: str = SECRET) -> str:
    return hmac.new(
        bytes.fromhex(secret), bytes.fromhex(framing(canonical, digest)), hashlib.sha256
    ).hexdigest()[:32]


def package(attrs: str, alg: str = "rsa-pss-sha256") -> str:
    canonical = canonical_attrs(parse_attrs(attrs))
    return "alg=%s;value=%s" % (alg, value_for(canonical))


SIGNATURE = package(ATTRS)


def test_attributes_are_closed_and_canonically_ordered() -> None:
    attrs = parse_attrs(ATTRS)
    assert attrs["contentType"] == "id-data"
    assert attrs["messageDigest"] == DIGEST
    assert canonical_attrs(attrs) == CANON
    shuffled = "signingTime=%s;signingCertificateV2=%s;messageDigest=%s;contentType=id-data" % (
        STAMP,
        CERT_HASH,
        DIGEST,
    )
    assert canonical_attrs(parse_attrs(shuffled)) == CANON
    for broken in (
        ATTRS.replace(DIGEST, DIGEST.upper()),
        ATTRS + ";messageDigest=" + DIGEST,
        ATTRS.replace(";signingTime=%s" % STAMP, ""),
        ATTRS.replace(DIGEST, DIGEST[:62]),
        ATTRS.replace(STAMP, "2026-06-01 00:00:00"),
        ATTRS + ";realm=example",
        ATTRS.replace("contentType=id-data", "contentType=ID-DATA"),
    ):
        with pytest.raises(ValueError):
            parse_attrs(broken)


def test_message_digest_is_taken_over_the_bytes() -> None:
    assert message_digest(MESSAGE) == DIGEST
    assert message_digest(MESSAGE) != hashlib.sha256(MESSAGE.encode("ascii")).hexdigest()
    assert message_digest("00" + MESSAGE) != DIGEST
    assert verify_digest(MESSAGE, DIGEST)["state"] == "ok"
    tail = DIGEST[:-1] + ("0" if DIGEST[-1] != "0" else "1")
    for broken in (tail, DIGEST.upper(), DIGEST[:62], DIGEST + "00"):
        with pytest.raises(ValueError):
            verify_digest(MESSAGE, broken)


def test_certificate_hash_is_the_essential_attribute() -> None:
    cert = parse_cert(CERT)
    assert cert["der"] == DER
    assert verify_certificate(cert, CERT_HASH)["state"] == "ok"
    for broken in (CERT_HASH[:-1] + ("0" if CERT_HASH[-1] != "0" else "1"), "0" * 64):
        with pytest.raises(ValueError):
            verify_certificate(cert, broken)
    with pytest.raises(ValueError):
        parse_cert("cert|der=%s" % DER[:8])
    with pytest.raises(ValueError):
        parse_cert("cert|hash=%s" % DER)


def test_window_and_algorithm_guard_the_signature() -> None:
    edge_stamp = "2026-06-01T01:10:00Z"
    edged = ATTRS.replace(STAMP, edge_stamp)
    edge = process_signed(MESSAGE, edged, CERT, package(edged), SECRET, POLICY, NOW)
    assert edge["state"] == "accepted"
    late_stamp = "2026-06-01T01:10:01Z"
    late = ATTRS.replace(STAMP, late_stamp)
    refused = process_signed(MESSAGE, late, CERT, package(late), SECRET, POLICY, NOW)
    assert refused["stage"] == "policy"
    assert refused["reason"] == "signing_time_out_of_window"
    bad_alg = package(ATTRS, alg="rsa-pkcs1-sha1")
    denied = process_signed(MESSAGE, ATTRS, CERT, bad_alg, SECRET, POLICY, NOW)
    assert denied["stage"] == "signature"
    assert denied["reason"] == "alg_not_permitted"
    tampered = "alg=rsa-pss-sha256;value=" + value_for(CANON)[:-1] + (
        "0" if value_for(CANON)[-1] != "0" else "1"
    )
    forged = process_signed(MESSAGE, ATTRS, CERT, tampered, SECRET, POLICY, NOW)
    assert forged["stage"] == "signature"
    assert forged["reason"] == "bad_signature"
    assert verify_signature(
        parse_signature(tampered), CANON, DIGEST, SECRET, POLICY
    )["reason"] == "bad_signature"


def test_signed_walk_reports_every_stage() -> None:
    outcome = process_signed(MESSAGE, ATTRS, CERT, SIGNATURE, SECRET, POLICY, NOW)
    assert outcome["state"] == "accepted"
    assert outcome["stage"] == "emit"
    assert outcome["stages"] == list(STAGES)
    assert outcome["canonical"] == CANON
    assert outcome["digest"] == DIGEST
    assert outcome["cert_hash"] == CERT_HASH
    assert outcome["alg"] == "rsa-pss-sha256"
    assert process_signed(MESSAGE, ATTRS, CERT, SIGNATURE, SECRET, POLICY, NOW) == outcome
    broken = process_signed(MESSAGE, ATTRS + ";messageDigest=" + DIGEST, CERT, SIGNATURE,
                            SECRET, POLICY, NOW)
    assert broken["stage"] == "parse"
    assert broken["stages"] == ["parse"]
    altered = process_signed("00" + MESSAGE, ATTRS, CERT, SIGNATURE, SECRET, POLICY, NOW)
    assert altered["stage"] == "digest"
    assert altered["stages"] == ["parse", "canonical", "digest"]
    assert altered["canonical"] == ""
    assert altered["digest"] == ""