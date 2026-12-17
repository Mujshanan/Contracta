"""AWS DynamoDB provider for the SPEC-001 external monotonic anchor.

Production deployment requirements:
* the table is an MRSC DynamoDB global table in three Regions;
* the table lives in a separately administered AWS account;
* callers use the AWS SDK credential chain and SigV4 (no static credentials);
* an Organizations SCP prevents table deletion, restore/replacement, PITR changes,
  and global-table topology changes except through a separately controlled process.

DynamoDB conditional writes serialize one policy item. This adapter cannot
defend against an administrator who can rewrite the table or change the
application's table identity. The account/organization guardrail and MRSC
configuration are part of the security boundary, not optional optimizations.
"""
from __future__ import annotations

from dataclasses import asdict
import json
import re
from typing import Any

from .spec001_anchor import AnchorSnapshot, AnchoredPolicyState, anchored_state_digest


class DynamoDBAnchorError(RuntimeError):
    """The remote anchor is unavailable, malformed, or misconfigured."""


class DynamoDBMonotonicAnchor:
    """ExternalMonotonicAnchor implementation backed by a DynamoDB table.

    Table schema: partition key policy_id (String). Each item stores:
      policy_id, generation (Number), state_json (String), state_digest_sha256
      (String).

    GetItem(ConsistentRead=True) and conditional UpdateItem are used; no
    eventually-consistent index or scan participates in authorization.
    """

    def __init__(self, client: Any, table_name: str) -> None:
        if not isinstance(table_name, str) or not re.fullmatch(
            r"[A-Za-z0-9_.-]{3,255}", table_name
        ):
            raise ValueError("invalid DynamoDB table name")
        if client is None:
            raise ValueError("a configured boto3 DynamoDB client is required")
        self._client = client
        self.table_name = table_name

    @classmethod
    def from_boto3(
        cls, table_name: str, *, region_name: str, endpoint_url: str | None = None
    ) -> "DynamoDBMonotonicAnchor":
        """Create an AWS SDK client using its standard credential chain.

        No credential arguments are accepted; boto3 resolves credentials via
        its standard provider chain. Production must use a short-lived workload
        role (for example, OIDC/web identity or an instance/task role), not
        long-lived IAM user keys. The SDK supplies SigV4 and TLS verification.
        A custom endpoint is allowed only over HTTPS; inject test clients for
        local emulators.
        """
        if not isinstance(region_name, str) or not region_name.strip():
            raise ValueError("an explicit AWS region is required")
        if endpoint_url is not None and not endpoint_url.startswith("https://"):
            raise ValueError("DynamoDB endpoint must use HTTPS")
        try:
            import boto3
            from botocore.config import Config
            client = boto3.client(
                "dynamodb",
                region_name=region_name,
                endpoint_url=endpoint_url,
                config=Config(
                    signature_version="v4",
                    retries={"mode": "standard", "max_attempts": 3},
                    connect_timeout=3,
                    read_timeout=5,
                ),
            )
        except Exception as exc:
            raise DynamoDBAnchorError("cannot initialize AWS DynamoDB client") from exc
        return cls(client, table_name)

    @staticmethod
    def _state_payload(state: AnchoredPolicyState) -> str:
        anchored_state_digest(state)
        return json.dumps(
            asdict(state), sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )

    @staticmethod
    def _decode_item(item: dict[str, Any], policy_id: str) -> AnchorSnapshot:
        try:
            if type(item) is not dict or set(item) != {
                "policy_id", "generation", "state_json", "state_digest_sha256"
            }:
                raise ValueError("item schema mismatch")
            key = item["policy_id"]["S"]
            generation_text = item["generation"]["N"]
            state_text = item["state_json"]["S"]
            stored_digest = item["state_digest_sha256"]["S"]
            if key != policy_id or not re.fullmatch(r"[1-9][0-9]*", generation_text):
                raise ValueError("invalid key or generation")
            generation = int(generation_text)
            if generation > 2**63 - 1:
                raise ValueError("generation exceeds supported integer range")

            def reject_duplicates(pairs):
                result = {}
                for k, v in pairs:
                    if k in result:
                        raise ValueError("duplicate state key")
                    result[k] = v
                return result

            raw = json.loads(state_text, object_pairs_hook=reject_duplicates)
            expected = {
                "policy_id", "root_fingerprint_sha256", "policy_sequence",
                "policy_digest_sha256", "root_epoch",
                "last_transition_digest_sha256",
            }
            if type(raw) is not dict or set(raw) != expected:
                raise ValueError("state schema mismatch")
            state = AnchoredPolicyState(**raw)
            digest = anchored_state_digest(state)
            if state.policy_id != policy_id or digest != stored_digest:
                raise ValueError("state digest or policy identity mismatch")
            return AnchorSnapshot(generation, state, digest)
        except Exception as exc:
            raise DynamoDBAnchorError("DynamoDB anchor item is malformed") from exc

    @staticmethod
    def _error_code(exc: Exception) -> str | None:
        response = getattr(exc, "response", None)
        if type(response) is dict:
            error = response.get("Error")
            if type(error) is dict:
                code = error.get("Code")
                if isinstance(code, str):
                    return code
        return None

    def read(self, policy_id: str) -> AnchorSnapshot | None:
        if not isinstance(policy_id, str) or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_.-]{0,63}", policy_id
        ):
            raise ValueError("invalid policy identifier")
        try:
            response = self._client.get_item(
                TableName=self.table_name,
                Key={"policy_id": {"S": policy_id}},
                ConsistentRead=True,
            )
            item = response.get("Item")
            if item is None:
                return None
            return self._decode_item(item, policy_id)
        except DynamoDBAnchorError:
            raise
        except Exception as exc:
            raise DynamoDBAnchorError("DynamoDB anchor read failed") from exc

    def provision(self, state: AnchoredPolicyState) -> AnchorSnapshot:
        """One-time out-of-band bootstrap; never called by the coordinator."""
        digest = anchored_state_digest(state)
        payload = self._state_payload(state)
        try:
            self._client.put_item(
                TableName=self.table_name,
                Item={
                    "policy_id": {"S": state.policy_id},
                    "generation": {"N": "1"},
                    "state_json": {"S": payload},
                    "state_digest_sha256": {"S": digest},
                },
                ConditionExpression="attribute_not_exists(#pk)",
                ExpressionAttributeNames={"#pk": "policy_id"},
            )
            return AnchorSnapshot(1, state, digest)
        except Exception as exc:
            if self._error_code(exc) == "ConditionalCheckFailedException":
                raise DynamoDBAnchorError("policy anchor is already provisioned") from exc
            raise DynamoDBAnchorError("DynamoDB anchor provisioning failed") from exc

    def compare_and_set(
        self, *, policy_id: str, expected_generation: int,
        expected_state_digest_sha256: str, next_state: AnchoredPolicyState,
    ) -> bool:
        if (
            not isinstance(policy_id, str)
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", policy_id)
            or type(expected_generation) is not int or expected_generation < 1
            or not isinstance(expected_state_digest_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_state_digest_sha256)
            or type(next_state) is not AnchoredPolicyState
            or next_state.policy_id != policy_id
        ):
            return False
        try:
            next_digest = anchored_state_digest(next_state)
            next_payload = self._state_payload(next_state)
            self._client.update_item(
                TableName=self.table_name,
                Key={"policy_id": {"S": policy_id}},
                UpdateExpression=(
                    "SET #generation = :next_generation, "
                    "#state = :next_state, #digest = :next_digest"
                ),
                ConditionExpression=(
                    "attribute_exists(#pk) AND #generation = :expected_generation "
                    "AND #digest = :expected_digest"
                ),
                ExpressionAttributeNames={
                    "#pk": "policy_id", "#generation": "generation",
                    "#state": "state_json", "#digest": "state_digest_sha256",
                },
                ExpressionAttributeValues={
                    ":next_generation": {"N": str(expected_generation + 1)},
                    ":next_state": {"S": next_payload},
                    ":next_digest": {"S": next_digest},
                    ":expected_generation": {"N": str(expected_generation)},
                    ":expected_digest": {"S": expected_state_digest_sha256},
                },
            )
            return True
        except Exception as exc:
            if self._error_code(exc) == "ConditionalCheckFailedException":
                return False
            raise DynamoDBAnchorError("DynamoDB anchor compare-and-set failed") from exc
