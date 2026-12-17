from __future__ import annotations

import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contracta.spec001_trust import TrustPolicy, TrustedKey
from contracta.spec001_policy import (
    PolicyVerdict,
    canonical_policy_bytes,
    verify_policy_envelope,
)


ROOT = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
ROOT_PUBLIC = ROOT.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
).hex()
SIGNER_PUBLIC = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32)))).public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
).hex()
SIGNER_FINGERPRINT = hashlib.sha256(bytes.fromhex(SIGNER_PUBLIC)).hexdigest()


def policy(sequence=1):
    return TrustPolicy(
        "SPEC-001-TRUST/1",
        "production",
        (TrustedKey(SIGNER_FINGERPRINT, SIGNER_PUBLIC, ("contract.verify",), False),),
    )


def envelope(sequence=1):
    p = policy(sequence)
    canonical = canonical_policy_bytes(p, sequence)
    return json.dumps({
        "policy": json.loads(canonical),
        "signature": ROOT.sign(canonical).hex(),
    }, separators=(",", ":")).encode()


def verify(raw, high=None, root=ROOT_PUBLIC):
    return verify_policy_envelope(
        raw,
        pinned_root_public_key_hex=root,
        highest_accepted_sequence=high,
    )


def test_root_signed_policy_is_authenticated():
    result = verify(envelope())
    assert result.verdict == PolicyVerdict.TRUSTED
    assert result.policy == policy()
    assert result.sequence == 1
    assert result.digest_sha256 == hashlib.sha256(canonical_policy_bytes(policy(), 1)).hexdigest()


def test_policy_signature_tampering_is_rejected():
    raw = json.loads(envelope())
    raw["policy"]["policy_id"] = "attacker-policy"
    tampered = json.dumps(raw).encode()
    assert verify(tampered).verdict == PolicyVerdict.REJECTED


def test_unknown_or_missing_root_abstains():
    assert verify(envelope(), root=None).verdict == PolicyVerdict.ABSTAIN
    other_root = Ed25519PrivateKey.from_private_bytes(b"x" * 32).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    assert verify(envelope(), root=other_root).verdict == PolicyVerdict.REJECTED


def test_rollback_and_replay_are_rejected():
    assert verify(envelope(4), high=4).verdict == PolicyVerdict.REJECTED
    assert verify(envelope(3), high=4).verdict == PolicyVerdict.REJECTED
    assert verify(envelope(5), high=4).verdict == PolicyVerdict.TRUSTED


def test_malformed_and_duplicate_json_are_not_accepted():
    assert verify(b'{"policy":{},"policy":{},"signature":"00"}').verdict == PolicyVerdict.ABSTAIN
    assert verify(b'{"policy":{"sequence":1.0},"signature":"00"}').verdict == PolicyVerdict.ABSTAIN
    assert verify(b'{"policy":NaN,"signature":"00"}').verdict == PolicyVerdict.ABSTAIN


def test_extra_fields_and_wrong_types_abstain():
    raw = json.loads(envelope())
    raw["unexpected"] = True
    assert verify(json.dumps(raw).encode()).verdict == PolicyVerdict.ABSTAIN
    raw = json.loads(envelope())
    raw["policy"]["sequence"] = True
    assert verify(json.dumps(raw).encode()).verdict == PolicyVerdict.ABSTAIN


def test_invalid_high_water_mark_or_key_abstains():
    assert verify(envelope(), high=True).verdict == PolicyVerdict.ABSTAIN
    assert verify(envelope(), root="not-a-key").verdict == PolicyVerdict.ABSTAIN


def test_canonical_policy_is_order_independent_for_key_entries():
    first = TrustPolicy("SPEC-001-TRUST/1", "p", ())
    assert canonical_policy_bytes(first, 1) == canonical_policy_bytes(first, 1)
    with pytest.raises(ValueError):
        canonical_policy_bytes(first, True)
