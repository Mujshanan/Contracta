from __future__ import annotations

import hashlib
import sqlite3
import threading


from contracta.spec001_policy_store import (
    PolicyStateError,
    SQLitePolicyStateStore,
)


POLICY_ID = "production"
ROOT_A = hashlib.sha256(b"root-a").hexdigest()
ROOT_B = hashlib.sha256(b"root-b").hexdigest()
DIGEST_1 = hashlib.sha256(b"policy-1").hexdigest()
DIGEST_2 = hashlib.sha256(b"policy-2").hexdigest()


def test_first_install_persists_and_survives_reopen(tmp_path):
    database = tmp_path / "state" / "policy.sqlite3"
    first = SQLitePolicyStateStore(database)
    assert first.read_state(POLICY_ID) is None
    assert first.persist_sequence(None, 1, POLICY_ID, ROOT_A, DIGEST_1)

    reopened = SQLitePolicyStateStore(database)
    assert reopened.read_state(POLICY_ID) == (ROOT_A, 1, DIGEST_1)


def test_compare_and_set_advances_only_from_exact_prior_sequence(tmp_path):
    store = SQLitePolicyStateStore(tmp_path / "policy.sqlite3")
    assert store.persist_sequence(None, 1, POLICY_ID, ROOT_A, DIGEST_1)
    assert not store.persist_sequence(None, 2, POLICY_ID, ROOT_A, DIGEST_2)
    assert not store.persist_sequence(0, 2, POLICY_ID, ROOT_A, DIGEST_2)
    assert not store.persist_sequence(1, 1, POLICY_ID, ROOT_A, DIGEST_2)
    assert store.persist_sequence(1, 2, POLICY_ID, ROOT_A, DIGEST_2)
    assert store.read_state(POLICY_ID) == (ROOT_A, 2, DIGEST_2)


def test_root_change_cannot_silently_reset_sequence(tmp_path):
    store = SQLitePolicyStateStore(tmp_path / "policy.sqlite3")
    assert store.persist_sequence(None, 1, POLICY_ID, ROOT_A, DIGEST_1)
    assert not store.persist_sequence(1, 2, POLICY_ID, ROOT_B, DIGEST_2)
    assert store.read_state(POLICY_ID) == (ROOT_A, 1, DIGEST_1)


def test_concurrent_compare_and_set_has_exactly_one_winner(tmp_path):
    database = tmp_path / "policy.sqlite3"
    initializer = SQLitePolicyStateStore(database)
    assert initializer.persist_sequence(None, 1, POLICY_ID, ROOT_A, DIGEST_1)
    stores = [SQLitePolicyStateStore(database), SQLitePolicyStateStore(database)]
    barrier = threading.Barrier(2)
    outcomes = []

    def advance(store, digest):
        barrier.wait()
        outcomes.append(
            store.persist_sequence(1, 2, POLICY_ID, ROOT_A, digest)
        )

    threads = [
        threading.Thread(target=advance, args=(stores[0], DIGEST_2)),
        threading.Thread(target=advance, args=(stores[1], hashlib.sha256(b"other").hexdigest())),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert all(not thread.is_alive() for thread in threads)
    assert sorted(outcomes) == [False, True]
    assert stores[0].read_state(POLICY_ID)[1] == 2


def test_invalid_inputs_fail_without_mutating_state(tmp_path):
    store = SQLitePolicyStateStore(tmp_path / "policy.sqlite3")
    assert not store.persist_sequence(True, 2, POLICY_ID, ROOT_A, DIGEST_2)
    assert not store.persist_sequence(None, True, POLICY_ID, ROOT_A, DIGEST_2)
    assert not store.persist_sequence(None, 1, "bad id", ROOT_A, DIGEST_1)
    assert not store.persist_sequence(None, 1, POLICY_ID, "x", DIGEST_1)
    assert store.read_state(POLICY_ID) is None


def test_corrupt_database_fails_closed(tmp_path):
    database = tmp_path / "corrupt.sqlite3"
    database.write_bytes(b"not a sqlite database")
    try:
        SQLitePolicyStateStore(database)
    except PolicyStateError:
        pass
    else:
        raise AssertionError("corrupt database must fail closed")


def test_memory_database_is_not_accepted_as_durable_storage():
    try:
        SQLitePolicyStateStore(":memory:")
    except ValueError:
        pass
    else:
        raise AssertionError("in-memory database must not be accepted")



def test_unrecognized_database_schema_fails_closed(tmp_path):
    database = tmp_path / "wrong-schema.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE policy_state (sequence TEXT)")
    connection.commit()
    connection.close()
    try:
        SQLitePolicyStateStore(database)
    except PolicyStateError:
        pass
    else:
        raise AssertionError("unknown database schema must fail closed")
