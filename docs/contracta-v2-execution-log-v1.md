# Contracta v2 Execution Log Record Profile (candidate v1)

**Status:** experimental implementation profile; pending protocol review.

Each LF-terminated canonical JSONL record contains exactly: protocol_version, evaluator_semantic_version, contract_digest, run_id, step_index, evidence_digest, source_attestations, selected_clause, verdict, assurance_grade, previous_closure_digest, and closure_digest.

The profile identifier is contracta.v2.execution-log.v1. The first step index is zero and its previous closure is the all-zero SHA-256 digest. Later indices are contiguous and each record binds the immediately preceding closure. source_attestations is an ordered array of SHA-256 reference digests. Verdicts are PASS, FAIL, ABSTAIN; grades are UNWITNESSED, SOURCE_ATTESTED, PARTIALLY_WITNESSED, WITNESSED.

The closure is SHA256(UTF8("contracta.v2.execution-record.v1:") || CanonicalJSON(record with closure_digest omitted)). JSON is compact, sorted-key canonical form. Unknown/missing/duplicate keys, noncanonical bytes, invalid types, and invalid enum values reject. Stable integrity categories are LOG_SEQUENCE, LOG_CHAIN, and LOG_DIGEST.

**Scope limitation:** this verifies record shape, ordering and internal chain integrity only. It does not prove completeness, attestor identity, source truth, or physical measurement truth. A valid prefix can be truncated without detection until a separately authenticated terminal checkpoint binds the final closure and claimed record count. The candidate signed terminal checkpoint and two-key run-authorization profile are specified separately; see [Signed Terminal Checkpoint v1](contracta-v2-signed-terminal-checkpoint-v1.md) and [Execution Provenance v1](contracta-v2-execution-provenance-v1.md).
