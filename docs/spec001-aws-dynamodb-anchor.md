# SPEC-001 AWS DynamoDB monotonic-anchor deployment

Status: provider adapter implemented; AWS deployment and live service validation are pending. This document is a deployment contract, not evidence that an AWS account has been configured.

## Architecture

- Use an AWS account dedicated to the anchor, separate from the application account and its administrators.
- Provision one DynamoDB **multi-Region strong consistency (MRSC)** global table in three supported Regions. Do not use a multi-Region eventual-consistency table for this security boundary.
- Table name: \`ContractaMonotonicAnchor\`; partition key: \`policy_id\` (String). No secondary index is used by the adapter.
- The workload assumes \`ContractaAnchorWriter\` through a narrowly scoped cross-account trust relationship. Use the AWS SDK credential provider chain and SigV4; do not store long-lived access keys in the repository.
- The application configuration pins the anchor account, table ARN/name, and a permitted MRSC replica Region. It must not accept a table name or endpoint from an untrusted contract, project, or agent.
- A separate AWS Organizations management/security function applies and monitors the SCP in \`infra/aws/spec001-anchor-protection-scp.json\`. The SCP is intentionally not removable by ordinary member-account administrators.
- Enable CloudTrail organization trails delivered to a separate security account and immutable retention destination. Alert on SCP changes, table policy/configuration changes, role trust changes, and anchor data-plane calls.

## Adapter semantics

- Reads use \`GetItem(ConsistentRead=True)\`.
- Initial provisioning uses conditional \`PutItem(attribute_not_exists(policy_id))\`; it is a controlled ceremony, never automatic bootstrap.
- Updates use one conditional \`UpdateItem\` requiring the exact expected generation and prior state digest, then write generation + 1 and the complete next state atomically.
- A conditional-check failure returns false. Network, permission, throttling, malformed-response, and service errors raise \`DynamoDBAnchorError\`; the coordinator must convert these to ABSTAIN and must not use local SQLite as a fallback.
- SDK retries are bounded. If a timeout occurs after AWS committed a write, a retry may encounter a stale condition. The caller must inspect authoritative state and reconcile explicitly; it must not infer failure or success from a timeout alone.

## Privileged rollback threat model

The adapter by itself does **not** resist an administrator who can rewrite the anchor item, restore an old table image, change the configured table identity, or change the writer role trust policy. A hash stored beside its state is not an independent witness.

The control model therefore assumes:
1. The application account cannot administer the anchor account.
2. Member-account administrators cannot mutate anchor items except through the writer role.
3. Member-account administrators cannot delete/restore/replace the table, alter MRSC topology, or rewrite the writer role trust/policies.
4. The Organizations management/security authority and its credentials are outside the anchor account's administrator threat boundary.
5. The management/security authority independently monitors SCP attachment and CloudTrail delivery.

The supplied SCP is a baseline, not a turnkey complete AWS organization policy. Before deployment, an AWS security engineer must validate action support, resource scoping, Organizations inheritance, the writer-role exception, and the protected role trust policy in the target organization. The management account can ultimately alter or detach an SCP; that authority is an explicit root-of-trust assumption. If that authority is in scope as malicious, DynamoDB in one AWS organization is insufficient: add a separately administered external witness/provider or hardware-backed monotonic authority.

## Backup and failover

- MRSC replica failover is the availability path. Configure the adapter against a surviving replica Region; all replicas must remain in the same MRSC global table.
- Do not restore a backup as a replacement authority. A DynamoDB restore creates a new table and requires table settings and access controls to be re-established. The SCP denies ordinary restore and table-topology operations.
- Stale application-side SQLite backups are detected because the external anchor generation/state digest is newer.
- A privileged rollback of the authoritative DynamoDB table is prevented only under the organization/SCP assumptions above. The unit test deliberately demonstrates that a fully privileged table rollback is invisible to the adapter alone.

## Bootstrap and recovery

1. Create the dedicated anchor account and three-Region MRSC table using an organization-controlled deployment pipeline.
2. Attach the SCP and verify it is attached at the correct organization/OU level.
3. Create the writer role with trust limited to the exact application workload principal and least-privilege GetItem/PutItem/UpdateItem permissions on the one table.
4. Verify no application or member-account administrator can assume the writer role or alter its trust/policy.
5. Independently verify the initial policy/root identity, then run the explicit one-time \`provision\` operation using the controlled bootstrap identity.
6. Record the account ID, table ARN, MRSC replica Regions, policy ID, bootstrap generation, and audit event IDs in the deployment record.
7. Test outage and failover in a non-production account before enabling authorization decisions.

Never re-bootstrap automatically after an empty read, table recreation, local cache loss, or restore. Missing or inconsistent state is ABSTAIN and requires a separately approved recovery procedure.

## Test evidence levels

| Test | Current evidence |
|---|---|
| Conditional-write concurrency | deterministic fake-client test; one winner expected |
| Service outage | deterministic fake-client test; read/write errors propagate |
| Regional failover | shared-authority fake-client model only; not a live MRSC failover test |
| Stale local backup | coordinator-level mismatch test |
| Privileged table rollback | explicit negative test proves adapter alone cannot detect it |
| SCP/IAM enforcement | policy artifact only; must be validated in the target AWS organization |
| Live AWS integration | not run; no AWS account, table, or credentials were supplied |

## References

- DynamoDB MRSC: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/global-tables-mrsc.html
- DynamoDB read consistency: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.ReadConsistency.html
- DynamoDB transactions and conditional writes: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
- DynamoDB point-in-time restore creates a new table: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/pointintimerecovery_restores.html
