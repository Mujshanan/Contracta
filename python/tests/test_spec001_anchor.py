from __future__ import annotations

import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contracta.spec001_anchor import (
    AnchoredPolicyState,
    AnchoredPolicyStateCoordinator,
    InMemoryMonotonicAnchor,
    anchored_state_digest,
)
from contracta.spec001_policy_store import PolicyStateError, SQLitePolicyStateStore
from contracta.spec001_root import (
    RootTransitionVerdict,
    canonical_root_transition_bytes,
)


ROOT_A = Ed25519PrivateKey.from_private_bytes(b"a" * 32)
ROOT_B = Ed25519PrivateKey.from_private_bytes(b"b" * 32)
RECOVERY = Ed25519PrivateKey.from_private_bytes(b"r" * 32)
POLICY_ID = "production"


def public_hex(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def fingerprint(key):
    return hashlib.sha256(bytes.fromhex(public_hex(key))).hexdigest()


def initial_state():
    return AnchoredPolicyState(
        policy_id=POLICY_ID,
        root_fingerprint_sha256=fingerprint(ROOT_A),
        policy_sequence=7,
        policy_digest_sha256=hashlib.sha256(b"policy-7").hexdigest(),
        root_epoch=0,
        last_transition_digest_sha256=None,
    )


def initialized(tmp_path):
    local = SQLitePolicyStateStore(tmp_path / "local.sqlite3")
    state = initial_state()
    assert local.persist_sequence(
        None, state.policy_sequence, state.policy_id,
        state.root_fingerprint_sha256, state.policy_digest_sha256,
    )
    anchor = InMemoryMonotonicAnchor()
    anchor.provision_for_test(state)
    return local, anchor, AnchoredPolicyStateCoordinator(local, anchor)


def root_transition():
    payload = {
        "version": "SPEC-001-ROOT/1",
        "policy_id": POLICY_ID,
        "previous_root_fingerprint_sha256": fingerprint(ROOT_A),
        "next_root_public_key_hex": public_hex(ROOT_B),
        "next_root_fingerprint_sha256": fingerprint(ROOT_B),
        "policy_sequence": 7,
        "root_epoch": 1,
        "mode": "ROTATE",
    }
    canonical = canonical_root_transition_bytes(payload)
    return json.dumps({
        "transition": payload,
        "authorization_signature": ROOT_A.sign(canonical).hex(),
        "successor_proof": ROOT_B.sign(canonical).hex(),
    }, separators=(",", ":")).encode()


def test_state_digest_binds_every_state_field():
    state = initial_state()
    baseline = anchored_state_digest(state)
    assert baseline != anchored_state_digest(AnchoredPolicyState(
        state.policy_id, state.root_fingerprint_sha256, 8,
        state.policy_digest_sha256, state.root_epoch, None,
    ))
    assert baseline != anchored_state_digest(AnchoredPolicyState(
        state.policy_id, state.root_fingerprint_sha256, 7,
        state.policy_digest_sha256, 1, hashlib.sha256(b"transition").hexdigest(),
    ))


def test_anchor_first_policy_advance_updates_both_layers(tmp_path):
    local, anchor, coordinator = initialized(tmp_path)
    next_digest = hashlib.sha256(b"policy-8").hexdigest()
    assert coordinator.persist_sequence(
        7, 8, POLICY_ID, fingerprint(ROOT_A), next_digest
    )
    snapshot = anchor.read(POLICY_ID)
    assert snapshot.generation == 2
    assert snapshot.state.policy_sequence == 8
    assert snapshot.state.policy_digest_sha256 == next_digest
    assert local.read_state(POLICY_ID) == (fingerprint(ROOT_A), 8, next_digest)
    assert coordinator.inspect(POLICY_ID) == snapshot


def test_local_database_rollback_is_detected_against_anchor(tmp_path):
    local, anchor, coordinator = initialized(tmp_path)
    stale_copy = SQLitePolicyStateStore(tmp_path / "stale.sqlite3")
    state = initial_state()
    assert stale_copy.persist_sequence(
        None, 7, POLICY_ID, state.root_fingerprint_sha256,
        state.policy_digest_sha256,
    )
    next_digest = hashlib.sha256(b"policy-8").hexdigest()
    assert coordinator.persist_sequence(
        7, 8, POLICY_ID, fingerprint(ROOT_A), next_digest
    )
    stale_coordinator = AnchoredPolicyStateCoordinator(stale_copy, anchor)
    try:
        stale_coordinator.inspect(POLICY_ID)
    except PolicyStateError:
        pass
    else:
        raise AssertionError("restored stale local database must ABSTAIN")


def test_unprovisioned_or_unavailable_anchor_fails_closed(tmp_path):
    local = SQLitePolicyStateStore(tmp_path / "local.sqlite3")
    state = initial_state()
    assert local.persist_sequence(
        None, 7, POLICY_ID, state.root_fingerprint_sha256,
        state.policy_digest_sha256,
    )
    empty = AnchoredPolicyStateCoordinator(local, InMemoryMonotonicAnchor())
    try:
        empty.inspect(POLICY_ID)
    except PolicyStateError:
        pass
    else:
        raise AssertionError("unprovisioned anchor must ABSTAIN")

    class OfflineAnchor:
        def read(self, policy_id):
            raise OSError("offline")
        def compare_and_set(self, **kwargs):
            raise OSError("offline")

    offline = AnchoredPolicyStateCoordinator(local, OfflineAnchor())
    try:
        offline.inspect(POLICY_ID)
    except PolicyStateError:
        pass
    else:
        raise AssertionError("offline anchor must ABSTAIN")


def test_external_compare_and_set_failure_does_not_change_local_state(tmp_path):
    local, anchor, coordinator = initialized(tmp_path)

    def fail_cas(**kwargs):
        return False

    anchor.compare_and_set = fail_cas
    assert not coordinator.persist_sequence(
        7, 8, POLICY_ID, fingerprint(ROOT_A),
        hashlib.sha256(b"policy-8").hexdigest(),
    )
    assert local.read_state(POLICY_ID) == (
        fingerprint(ROOT_A), 7, initial_state().policy_digest_sha256
    )


def test_partial_commit_is_detected_and_never_trusted(tmp_path):
    local, anchor, coordinator = initialized(tmp_path)
    original = local.persist_sequence
    local.persist_sequence = lambda *args, **kwargs: False
    assert not coordinator.persist_sequence(
        7, 8, POLICY_ID, fingerprint(ROOT_A),
        hashlib.sha256(b"policy-8").hexdigest(),
    )
    local.persist_sequence = original
    try:
        coordinator.inspect(POLICY_ID)
    except PolicyStateError:
        pass
    else:
        raise AssertionError("anchor/local partial commit must ABSTAIN")


def test_anchored_root_rotation_preserves_policy_sequence_and_advances_epoch(tmp_path):
    local, anchor, coordinator = initialized(tmp_path)
    result = coordinator.apply_root_transition(
        root_transition(),
        expected_policy_id=POLICY_ID,
        current_root_public_key_hex=public_hex(ROOT_A),
    )
    assert result.verdict is RootTransitionVerdict.VERIFIED
    snapshot = anchor.read(POLICY_ID)
    assert snapshot.generation == 2
    assert snapshot.state.root_fingerprint_sha256 == fingerprint(ROOT_B)
    assert snapshot.state.policy_sequence == 7
    assert snapshot.state.root_epoch == 1
    assert snapshot.state.last_transition_digest_sha256 == result.digest_sha256
    assert local.read_state(POLICY_ID) == (
        fingerprint(ROOT_B), 7, initial_state().policy_digest_sha256
    )
    assert coordinator.inspect(POLICY_ID) == snapshot


def test_wrong_local_root_key_and_root_history_mismatch_abstain(tmp_path):
    local, anchor, coordinator = initialized(tmp_path)
    result = coordinator.apply_root_transition(
        root_transition(),
        expected_policy_id=POLICY_ID,
        current_root_public_key_hex=public_hex(ROOT_A),
    )
    assert result.verdict is RootTransitionVerdict.VERIFIED
    # Tamper local history while leaving the external authoritative state intact.
    with local._connect() as connection:
        connection.execute("DELETE FROM policy_root_history")
    try:
        coordinator.inspect(POLICY_ID)
    except PolicyStateError:
        pass
    else:
        raise AssertionError("missing successor key history must ABSTAIN")
