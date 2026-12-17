from __future__ import annotations

from copy import deepcopy
from threading import Barrier, Lock, Thread

import pytest

from contracta.spec001_anchor import AnchoredPolicyState, anchored_state_digest
from contracta.spec001_dynamodb_anchor import (
    DynamoDBAnchorError,
    DynamoDBMonotonicAnchor,
)


class FakeClientError(Exception):
    def __init__(self, code):
        self.response = {"Error": {"Code": code}}
        super().__init__(code)


class SharedDynamoDB:
    def __init__(self):
        self.items = {}
        self.lock = Lock()
        self.offline = False

    def get_item(self, **kwargs):
        if self.offline:
            raise OSError("simulated service outage")
        with self.lock:
            item = self.items.get(kwargs["Key"]["policy_id"]["S"])
            return {"Item": deepcopy(item)} if item is not None else {}

    def put_item(self, **kwargs):
        if self.offline:
            raise OSError("simulated service outage")
        key = kwargs["Item"]["policy_id"]["S"]
        with self.lock:
            if key in self.items:
                raise FakeClientError("ConditionalCheckFailedException")
            self.items[key] = deepcopy(kwargs["Item"])

    def update_item(self, **kwargs):
        if self.offline:
            raise OSError("simulated service outage")
        key = kwargs["Key"]["policy_id"]["S"]
        names = kwargs["ExpressionAttributeNames"]
        values = kwargs["ExpressionAttributeValues"]
        with self.lock:
            item = self.items.get(key)
            if (
                item is None
                or item["generation"]["N"] != values[":expected_generation"]["N"]
                or item["state_digest_sha256"]["S"] != values[":expected_digest"]["S"]
            ):
                raise FakeClientError("ConditionalCheckFailedException")
            item[names["#generation"]] = deepcopy(values[":next_generation"])
            item[names["#state"]] = deepcopy(values[":next_state"])
            item[names["#digest"]] = deepcopy(values[":next_digest"])


def state(sequence=1, label=b"policy-1"):
    import hashlib
    return AnchoredPolicyState(
        "policyA",
        hashlib.sha256(b"root").hexdigest(),
        sequence,
        hashlib.sha256(label).hexdigest(),
        0,
        None,
    )


def make_anchor(shared):
    return DynamoDBMonotonicAnchor(shared, "contracta-anchor")


def test_bootstrap_is_one_time_and_reads_strongly_consistent():
    shared = SharedDynamoDB()
    anchor = make_anchor(shared)
    initial = state()
    snapshot = anchor.provision(initial)
    assert snapshot.generation == 1
    assert anchor.read("policyA") == snapshot
    with pytest.raises(DynamoDBAnchorError):
        anchor.provision(initial)
    assert shared.items["policyA"]["generation"]["N"] == "1"


def test_concurrent_writers_from_same_generation_exactly_one_wins():
    shared = SharedDynamoDB()
    anchor = make_anchor(shared)
    initial = anchor.provision(state())
    barrier = Barrier(3)
    outcomes = []
    outcomes_lock = Lock()

    def writer(label):
        barrier.wait()
        candidate = state(2, label)
        result = anchor.compare_and_set(
            policy_id="policyA",
            expected_generation=initial.generation,
            expected_state_digest_sha256=initial.state_digest_sha256,
            next_state=candidate,
        )
        with outcomes_lock:
            outcomes.append(result)

    threads = [Thread(target=writer, args=(b"writer-a",)),
               Thread(target=writer, args=(b"writer-b",))]
    for thread in threads:
        thread.start()
    barrier.wait()
    for thread in threads:
        thread.join()
    assert sorted(outcomes) == [False, True]
    current = anchor.read("policyA")
    assert current.generation == 2
    assert current.state.policy_sequence == 2


def test_service_outage_fails_closed_for_read_and_write():
    shared = SharedDynamoDB()
    anchor = make_anchor(shared)
    initial = anchor.provision(state())
    shared.offline = True
    with pytest.raises(DynamoDBAnchorError):
        anchor.read("policyA")
    with pytest.raises(DynamoDBAnchorError):
        anchor.compare_and_set(
            policy_id="policyA", expected_generation=initial.generation,
            expected_state_digest_sha256=initial.state_digest_sha256,
            next_state=state(2, b"policy-2"),
        )


def test_regional_failover_uses_same_mrsc_authoritative_item():
    # Two independently configured regional clients share the same authoritative
    # MRSC table state. This models endpoint failover; only the live AWS test can
    # validate AWS's actual multi-Region service behavior.
    shared = SharedDynamoDB()
    primary_region_client = make_anchor(shared)
    failover_region_client = make_anchor(shared)
    initial = primary_region_client.provision(state())
    assert failover_region_client.read("policyA") == initial
    assert primary_region_client.compare_and_set(
        policy_id="policyA", expected_generation=1,
        expected_state_digest_sha256=initial.state_digest_sha256,
        next_state=state(2, b"policy-2"),
    )
    assert failover_region_client.read("policyA").generation == 2


def test_stale_local_backup_is_detectable_by_external_generation():
    shared = SharedDynamoDB()
    anchor = make_anchor(shared)
    old = anchor.provision(state())
    assert anchor.compare_and_set(
        policy_id="policyA", expected_generation=old.generation,
        expected_state_digest_sha256=old.state_digest_sha256,
        next_state=state(2, b"policy-2"),
    )
    # A restored local cache still claims generation 1. The authoritative
    # service returns generation 2; the coordinator compares state and ABSTAINS.
    assert anchor.read("policyA").generation == 2
    assert old.generation == 1


def test_privileged_table_rollback_is_outside_adapter_guarantee_and_detected_as_limit():
    shared = SharedDynamoDB()
    anchor = make_anchor(shared)
    old = anchor.provision(state())
    assert anchor.compare_and_set(
        policy_id="policyA", expected_generation=1,
        expected_state_digest_sha256=old.state_digest_sha256,
        next_state=state(2, b"policy-2"),
    )
    # Simulate a privileged actor restoring the entire DynamoDB item to an old
    # snapshot. The adapter has no independent witness and cannot detect it.
    with shared.lock:
        shared.items["policyA"] = deepcopy({
            "policy_id": {"S": "policyA"},
            "generation": {"N": "1"},
            "state_json": {"S": anchor._state_payload(old.state)},
            "state_digest_sha256": {"S": anchored_state_digest(old.state)},
        })
    assert anchor.read("policyA") == old


def test_malformed_or_tampered_remote_item_abstains():
    shared = SharedDynamoDB()
    anchor = make_anchor(shared)
    anchor.provision(state())
    with shared.lock:
        shared.items["policyA"]["state_digest_sha256"]["S"] = "0" * 64
    with pytest.raises(DynamoDBAnchorError):
        anchor.read("policyA")


def test_compare_and_set_rejects_stale_generation_without_mutation():
    shared = SharedDynamoDB()
    anchor = make_anchor(shared)
    initial = anchor.provision(state())
    assert anchor.compare_and_set(
        policy_id="policyA", expected_generation=1,
        expected_state_digest_sha256=initial.state_digest_sha256,
        next_state=state(2, b"policy-2"),
    )
    assert not anchor.compare_and_set(
        policy_id="policyA", expected_generation=1,
        expected_state_digest_sha256=initial.state_digest_sha256,
        next_state=state(3, b"policy-3"),
    )
    assert anchor.read("policyA").generation == 2

def test_anchor_account_guardrail_denies_direct_data_mutation_and_table_rollback():
    import json
    from pathlib import Path

    policy = json.loads(Path("infra/aws/spec001-anchor-protection-scp.json").read_text())
    statements = {item["Sid"]: item for item in policy["Statement"]}
    writes = statements["DenyAnchorItemMutationExceptWorkloadWriter"]
    assert writes["Effect"] == "Deny"
    assert set(writes["Action"]) >= {
        "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
        "dynamodb:BatchWriteItem", "dynamodb:TransactWriteItems",
    }
    assert writes["Condition"]["ArnNotLike"]["aws:PrincipalArn"].endswith(
        ":role/ContractaAnchorWriter"
    )
    rollback = statements["DenyAnchorTableReplacementAndTopologyChanges"]
    assert set(rollback["Action"]) >= {
        "dynamodb:DeleteTable", "dynamodb:RestoreTableFromBackup",
        "dynamodb:RestoreTableToPointInTime", "dynamodb:UpdateTable",
        "dynamodb:UpdateGlobalTable", "dynamodb:DeleteGlobalTable",
    }
    protected_role = statements["DenyWriterRoleTrustAndPolicyMutation"]
    assert protected_role["Effect"] == "Deny"
    assert "iam:UpdateAssumeRolePolicy" in protected_role["Action"]
