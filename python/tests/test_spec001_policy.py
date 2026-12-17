from __future__ import annotations

import hashlib
import json
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contracta.spec001 import _canonical, parse_contract
from contracta.spec001_trust import TrustPolicy, TrustedKey, TrustVerdict
from contracta.spec001_policy_store import SQLitePolicyStateStore
from contracta.spec001_policy import (
    PolicyVerdict,
    PolicyVerification,
    canonical_policy_bytes,
    verify_policy_envelope,
    evaluate_authenticated_signer_trust,
)


ROOT = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
ROOT_PUBLIC = ROOT.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
).hex()
SIGNER_PRIVATE = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
SIGNER_PUBLIC = SIGNER_PRIVATE.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
).hex()
SIGNER_FINGERPRINT = hashlib.sha256(bytes.fromhex(SIGNER_PUBLIC)).hexdigest()


BASE_CONTRACT = """CONTRACT edge_reserve_guard
¶1.0 identity
├── ¶1.1 name := "edge_reserve_guard"
└── ¶1.2 class := "grid-reserve-edge"
¶2.0 evidence
├── ¶2.1 charge_wh : [0, 100000]
└── ¶2.2 reserve_wh : [0, 100000]
END CONTRACT
"""


def signed_contract():
    trailer = (
        "¶0.0 trailer\n"
        + "├── ¶0.1 hash := sha256:" + "00" * 32 + "\n"
        + "├── ¶0.2 sig := ed25519:" + "00" * 64 + "\n"
        + "├── ¶0.3 pub := ed25519:" + SIGNER_PUBLIC + "\n"
        + "└── ¶0.4 key := sha256:" + SIGNER_FINGERPRINT + "\n"
    )
    source = BASE_CONTRACT.replace("END CONTRACT", trailer + "END CONTRACT")
    parsed = parse_contract(source)
    canonical = _canonical(parsed.nodes, parsed.contract_id)
    digest = hashlib.sha256(canonical).hexdigest()
    signature = SIGNER_PRIVATE.sign(canonical).hex()
    source = re.sub(
        r"(¶0\.1 hash := sha256:)[0-9a-fA-F]{64}",
        lambda m: m.group(1) + digest, source, count=1,
    )
    return re.sub(
        r"(¶0\.2 sig := ed25519:)[0-9a-fA-F]{128}",
        lambda m: m.group(1) + signature, source, count=1,
    )


def policy(sequence=1, policy_id="production"):
    return TrustPolicy(
        "SPEC-001-TRUST/1",
        policy_id,
        (TrustedKey(SIGNER_FINGERPRINT, SIGNER_PUBLIC, ("contract.verify",), False),),
    )


def envelope(sequence=1, policy_id="production"):
    p = policy(sequence, policy_id)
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
        expected_policy_id="production",
    )


def test_root_signed_policy_is_authenticated():
    result = verify(envelope())
    assert result.verdict == PolicyVerdict.TRUSTED
    assert result.policy == policy()
    assert result.sequence == 1
    assert result.digest_sha256 == hashlib.sha256(canonical_policy_bytes(policy(), 1)).hexdigest()


def test_policy_signature_tampering_is_rejected():
    raw = json.loads(envelope())
    raw["policy"]["keys"][0]["scopes"].append("contract.admin")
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


def test_canonical_policy_sorts_key_entries_and_rejects_boolean_sequence():
    second_public = Ed25519PrivateKey.from_private_bytes(b"z" * 32).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    second_fingerprint = hashlib.sha256(bytes.fromhex(second_public)).hexdigest()
    first = TrustedKey(SIGNER_FINGERPRINT, SIGNER_PUBLIC, ("contract.verify",))
    second = TrustedKey(second_fingerprint, second_public, ("contract.verify",))
    forward = TrustPolicy("SPEC-001-TRUST/1", "p", (first, second))
    reverse = TrustPolicy("SPEC-001-TRUST/1", "p", (second, first))
    assert canonical_policy_bytes(forward, 1) == canonical_policy_bytes(reverse, 1)
    try:
        canonical_policy_bytes(forward, True)
    except ValueError:
        pass
    else:
        raise AssertionError("boolean sequence must be rejected")


def test_authenticated_policy_authorizes_only_after_atomic_persistence():
    parsed = parse_contract(signed_contract())
    calls = []

    def persist(previous, accepted, policy_id, root_fingerprint, policy_digest):
        calls.append((previous, accepted, policy_id, root_fingerprint, policy_digest))
        return True

    verdict, verification = evaluate_authenticated_signer_trust(
        parsed,
        envelope(),
        pinned_root_public_key_hex=ROOT_PUBLIC,
        highest_accepted_sequence=None,
        expected_policy_id="production",
        required_scope="contract.verify",
        persist_sequence=persist,
    )
    assert verdict is TrustVerdict.TRUSTED
    assert verification.verdict is PolicyVerdict.TRUSTED
    assert calls == [(
        None, 1, "production",
        hashlib.sha256(bytes.fromhex(ROOT_PUBLIC)).hexdigest(),
        hashlib.sha256(canonical_policy_bytes(policy(), 1)).hexdigest(),
    )]


def test_missing_or_failed_persistence_abstains():
    parsed = parse_contract(signed_contract())
    for callback in (None, lambda *args: False):
        verdict, verification = evaluate_authenticated_signer_trust(
            parsed,
            envelope(),
            pinned_root_public_key_hex=ROOT_PUBLIC,
            highest_accepted_sequence=None,
            expected_policy_id="production",
            required_scope="contract.verify",
            persist_sequence=callback,
        )
        assert verdict is TrustVerdict.ABSTAIN
        assert verification.verdict is PolicyVerdict.ABSTAIN


def test_persistence_exception_abstains():
    parsed = parse_contract(signed_contract())

    def fail(*args):
        raise OSError("durable store unavailable")

    verdict, verification = evaluate_authenticated_signer_trust(
        parsed,
        envelope(),
        pinned_root_public_key_hex=ROOT_PUBLIC,
        highest_accepted_sequence=None,
        expected_policy_id="production",
        required_scope="contract.verify",
        persist_sequence=fail,
    )
    assert verdict is TrustVerdict.ABSTAIN
    assert verification.verdict is PolicyVerdict.ABSTAIN


def test_invalid_parse_abstains_before_policy_persistence():
    calls = []
    verdict, verification = evaluate_authenticated_signer_trust(
        None,
        envelope(),
        pinned_root_public_key_hex=ROOT_PUBLIC,
        highest_accepted_sequence=None,
        expected_policy_id="production",
        required_scope="contract.verify",
        persist_sequence=lambda *args: calls.append(args) or True,
    )
    assert verdict is TrustVerdict.ABSTAIN
    assert verification.verdict is PolicyVerdict.ABSTAIN
    assert calls == []



def test_authenticated_authorization_uses_reopened_sqlite_state(tmp_path):
    database = tmp_path / "policy-state.sqlite3"
    store = SQLitePolicyStateStore(database)
    parsed = parse_contract(signed_contract())

    first_verdict, first_verification = evaluate_authenticated_signer_trust(
        parsed,
        envelope(1),
        pinned_root_public_key_hex=ROOT_PUBLIC,
        highest_accepted_sequence=None,
        expected_policy_id="production",
        required_scope="contract.verify",
        persist_sequence=store.persist_sequence,
    )
    assert first_verdict is TrustVerdict.TRUSTED
    assert first_verification.sequence == 1

    restarted_store = SQLitePolicyStateStore(database)
    stored_root, stored_sequence, stored_digest = restarted_store.read_state("production")
    assert stored_root == hashlib.sha256(bytes.fromhex(ROOT_PUBLIC)).hexdigest()
    assert stored_sequence == 1
    assert stored_digest == first_verification.digest_sha256

    second_verdict, second_verification = evaluate_authenticated_signer_trust(
        parsed,
        envelope(2),
        pinned_root_public_key_hex=ROOT_PUBLIC,
        highest_accepted_sequence=stored_sequence,
        expected_policy_id="production",
        required_scope="contract.verify",
        persist_sequence=restarted_store.persist_sequence,
    )
    assert second_verdict is TrustVerdict.TRUSTED
    assert second_verification.sequence == 2
    assert restarted_store.read_state("production")[1] == 2


def test_authenticated_authorization_rejects_stale_database_sequence(tmp_path):
    store = SQLitePolicyStateStore(tmp_path / "policy-state.sqlite3")
    assert store.persist_sequence(
        None, 1, "production",
        hashlib.sha256(bytes.fromhex(ROOT_PUBLIC)).hexdigest(),
        hashlib.sha256(canonical_policy_bytes(policy(1), 1)).hexdigest(),
    )
    parsed = parse_contract(signed_contract())
    verdict, verification = evaluate_authenticated_signer_trust(
        parsed,
        envelope(2),
        pinned_root_public_key_hex=ROOT_PUBLIC,
        highest_accepted_sequence=None,
        expected_policy_id="production",
        required_scope="contract.verify",
        persist_sequence=store.persist_sequence,
    )
    assert verdict is TrustVerdict.ABSTAIN
    assert verification.verdict is PolicyVerdict.ABSTAIN
    assert store.read_state("production")[1] == 1



def test_expected_policy_id_is_pinned_out_of_band():
    legacy_named_policy = envelope(1, policy_id="legacy-production")
    assert verify(legacy_named_policy).verdict is PolicyVerdict.ABSTAIN
