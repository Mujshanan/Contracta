"""Opt-in live AWS MRSC integration test.

Run only in a dedicated test account with a three-Region MRSC table:
CONTRACTA_DDB_LIVE=1
CONTRACTA_DDB_TABLE=ContractaMonotonicAnchor
CONTRACTA_DDB_REGION_A=...
CONTRACTA_DDB_REGION_B=...
The test creates a unique policy item and intentionally leaves it for audit.
"""
from __future__ import annotations

import hashlib
import os
import uuid

import pytest

from contracta.spec001_anchor import AnchoredPolicyState
from contracta.spec001_dynamodb_anchor import DynamoDBMonotonicAnchor


pytestmark = pytest.mark.skipif(
    os.getenv("CONTRACTA_DDB_LIVE") != "1",
    reason="live AWS MRSC test is opt-in",
)


def test_live_mrsc_cross_region_read_observes_committed_generation():
    table = os.environ["CONTRACTA_DDB_TABLE"]
    region_a = os.environ["CONTRACTA_DDB_REGION_A"]
    region_b = os.environ["CONTRACTA_DDB_REGION_B"]
    policy_id = "live-" + uuid.uuid4().hex[:24]
    root = hashlib.sha256(b"contracta-live-test-root").hexdigest()
    first_digest = hashlib.sha256(b"live-policy-1").hexdigest()
    second_digest = hashlib.sha256(b"live-policy-2").hexdigest()
    primary = DynamoDBMonotonicAnchor.from_boto3(
        table, region_name=region_a
    )
    failover = DynamoDBMonotonicAnchor.from_boto3(
        table, region_name=region_b
    )
    initial_state = AnchoredPolicyState(
        policy_id, root, 1, first_digest, 0, None
    )
    initial = primary.provision(initial_state)
    assert failover.read(policy_id) == initial

    next_state = AnchoredPolicyState(
        policy_id, root, 2, second_digest, 0, None
    )
    assert primary.compare_and_set(
        policy_id=policy_id,
        expected_generation=initial.generation,
        expected_state_digest_sha256=initial.state_digest_sha256,
        next_state=next_state,
    )
    observed = failover.read(policy_id)
    assert observed is not None
    assert observed.generation == 2
    assert observed.state == next_state
