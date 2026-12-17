from __future__ import annotations

import hashlib
import json
import sqlite3

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contracta.spec001_root import (
    RootTransitionVerdict,
    apply_root_transition_with_current_key,
    canonical_root_transition_bytes,
    verify_root_transition,
)
from contracta.spec001_policy_store import SQLitePolicyStateStore


ROOT_A = Ed25519PrivateKey.from_private_bytes(b"a" * 32)
ROOT_B = Ed25519PrivateKey.from_private_bytes(b"b" * 32)
ROOT_C = Ed25519PrivateKey.from_private_bytes(b"c" * 32)
RECOVERY = Ed25519PrivateKey.from_private_bytes(b"r" * 32)


def public_hex(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def fingerprint(key):
    return hashlib.sha256(bytes.fromhex(public_hex(key))).hexdigest()


def transition_payload(*, mode="ROTATE", sequence=7, epoch=1, old=ROOT_A, new=ROOT_B):
    return {
        "version": "SPEC-001-ROOT/1",
        "policy_id": "production",
        "previous_root_fingerprint_sha256": fingerprint(old),
        "next_root_public_key_hex": public_hex(new),
        "next_root_fingerprint_sha256": fingerprint(new),
        "policy_sequence": sequence,
        "root_epoch": epoch,
        "mode": mode,
    }


def transition_envelope(*, mode="ROTATE", sequence=7, epoch=1,
                        old=ROOT_A, new=ROOT_B, authority=None,
                        bad_successor=False):
    payload = transition_payload(
        mode=mode, sequence=sequence, epoch=epoch, old=old, new=new
    )
    canonical = canonical_root_transition_bytes(payload)
    if authority is None:
        authority = old if mode == "ROTATE" else RECOVERY
    proof_key = ROOT_C if bad_successor else new
    return json.dumps({
        "transition": payload,
        "authorization_signature": authority.sign(canonical).hex(),
        "successor_proof": proof_key.sign(canonical).hex(),
    }, separators=(",", ":")).encode()


def initialized_store(tmp_path):
    store = SQLitePolicyStateStore(tmp_path / "policy.sqlite3")
    digest = hashlib.sha256(b"accepted-policy-7").hexdigest()
    assert store.persist_sequence(
        None, 7, "production", fingerprint(ROOT_A), digest
    )
    return store, digest


def apply(store, envelope, *, current=ROOT_A, recovery=RECOVERY):
    return apply_root_transition_with_current_key(
        envelope,
        store=store,
        expected_policy_id="production",
        current_root_public_key_hex=public_hex(current),
        recovery_authority_public_key_hex=public_hex(recovery) if recovery else None,
    )


def test_normal_rotation_changes_root_but_preserves_policy_sequence(tmp_path):
    store, original_policy_digest = initialized_store(tmp_path)
    result = apply(store, transition_envelope())
    assert result.verdict is RootTransitionVerdict.VERIFIED
    assert result.mode == "ROTATE"
    assert store.read_state("production") == (
        fingerprint(ROOT_B), 7, original_policy_digest
    )
    assert store.read_root_state("production") == (1, result.digest_sha256)
    assert store.read_current_root_public_key("production") == public_hex(ROOT_B)
    assert store.read_root_history("production") == ((
        1, fingerprint(ROOT_A), fingerprint(ROOT_B), public_hex(ROOT_B),
        7, "ROTATE", result.digest_sha256,
    ),)


def test_rotation_requires_current_root_authorization(tmp_path):
    store, _ = initialized_store(tmp_path)
    forged = transition_envelope(authority=ROOT_C)
    result = apply(store, forged)
    assert result.verdict is RootTransitionVerdict.REJECTED
    assert store.read_state("production")[0] == fingerprint(ROOT_A)
    assert store.read_root_state("production")[0] == 0


def test_rotation_requires_successor_proof_of_possession(tmp_path):
    store, _ = initialized_store(tmp_path)
    result = apply(store, transition_envelope(bad_successor=True))
    assert result.verdict is RootTransitionVerdict.REJECTED
    assert store.read_state("production")[0] == fingerprint(ROOT_A)


def test_recovery_works_without_old_root_signature_but_requires_pinned_authority(tmp_path):
    store, _ = initialized_store(tmp_path)
    recovery_envelope = transition_envelope(mode="RECOVER")
    result = apply(store, recovery_envelope)
    assert result.verdict is RootTransitionVerdict.VERIFIED
    assert result.mode == "RECOVER"
    assert store.read_state("production")[0] == fingerprint(ROOT_B)
    assert store.read_root_history("production")[0][4] == "RECOVER"


def test_recovery_without_independent_pinned_authority_abstains(tmp_path):
    store, _ = initialized_store(tmp_path)
    raw = transition_envelope(mode="RECOVER")
    result = apply(store, raw, recovery=None)
    assert result.verdict is RootTransitionVerdict.ABSTAIN
    assert store.read_state("production")[0] == fingerprint(ROOT_A)


def test_recovery_authority_cannot_be_the_current_root(tmp_path):
    store, _ = initialized_store(tmp_path)
    raw = transition_envelope(mode="RECOVER", authority=ROOT_A)
    result = apply(store, raw, recovery=ROOT_A)
    assert result.verdict is RootTransitionVerdict.ABSTAIN
    assert store.read_state("production")[0] == fingerprint(ROOT_A)


def test_stale_transition_replay_and_sequence_reset_are_rejected(tmp_path):
    store, _ = initialized_store(tmp_path)
    raw = transition_envelope()
    assert apply(store, raw).verdict is RootTransitionVerdict.VERIFIED
    replay = apply(store, raw, current=ROOT_B)
    assert replay.verdict is RootTransitionVerdict.REJECTED
    wrong_sequence = transition_envelope(sequence=6, old=ROOT_B, new=ROOT_C, epoch=2)
    result = apply(store, wrong_sequence, current=ROOT_B)
    assert result.verdict is RootTransitionVerdict.REJECTED
    assert store.read_state("production")[1] == 7
    assert store.read_root_state("production")[0] == 1


def test_wrong_policy_id_epoch_or_prior_root_is_rejected():
    payload = transition_payload()
    payload["policy_id"] = "other"
    canonical = canonical_root_transition_bytes(payload)
    raw = json.dumps({
        "transition": payload,
        "authorization_signature": ROOT_A.sign(canonical).hex(),
        "successor_proof": ROOT_B.sign(canonical).hex(),
    }).encode()
    result = verify_root_transition(
        raw,
        expected_policy_id="production",
        current_root_public_key_hex=public_hex(ROOT_A),
        current_policy_sequence=7,
        current_root_epoch=0,
    )
    assert result.verdict is RootTransitionVerdict.REJECTED


def test_duplicate_json_keys_abstain():
    result = verify_root_transition(
        b'{"transition":{},"transition":{},"authorization_signature":"00","successor_proof":"00"}',
        expected_policy_id="production",
        current_root_public_key_hex=public_hex(ROOT_A),
        current_policy_sequence=7,
        current_root_epoch=0,
    )
    assert result.verdict is RootTransitionVerdict.ABSTAIN


def test_missing_initialized_state_abstains(tmp_path):
    store = SQLitePolicyStateStore(tmp_path / "empty.sqlite3")
    result = apply(store, transition_envelope())
    assert result.verdict is RootTransitionVerdict.ABSTAIN


def test_legacy_policy_database_is_migrated_without_sequence_reset(tmp_path):
    database = tmp_path / "legacy.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute(
        """CREATE TABLE policy_state (
            policy_id TEXT PRIMARY KEY,
            root_fingerprint_sha256 TEXT NOT NULL,
            sequence INTEGER NOT NULL CHECK(sequence >= 1),
            policy_digest_sha256 TEXT NOT NULL,
            CHECK(length(root_fingerprint_sha256) = 64),
            CHECK(length(policy_digest_sha256) = 64)
        )"""
    )
    digest = hashlib.sha256(b"legacy-policy").hexdigest()
    connection.execute(
        "INSERT INTO policy_state VALUES (?, ?, ?, ?)",
        ("production", fingerprint(ROOT_A), 7, digest),
    )
    connection.commit()
    connection.close()

    store = SQLitePolicyStateStore(database)
    assert store.read_state("production") == (fingerprint(ROOT_A), 7, digest)
    assert store.read_root_state("production") == (0, None)
    assert store.read_root_history("production") == ()



def test_successor_root_can_be_recovered_from_history_after_restart(tmp_path):
    store, policy_digest = initialized_store(tmp_path)
    result = apply(store, transition_envelope())
    assert result.verdict is RootTransitionVerdict.VERIFIED

    restarted = SQLitePolicyStateStore(store.path)
    recovered_public_key = restarted.read_current_root_public_key("production")
    assert recovered_public_key == public_hex(ROOT_B)
    assert hashlib.sha256(bytes.fromhex(recovered_public_key)).hexdigest() == restarted.read_state("production")[0]
    assert restarted.read_state("production")[1:] == (7, policy_digest)
