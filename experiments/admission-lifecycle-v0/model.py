"""Experimental admission-to-attestation lifecycle reference model.

This is a transition-system model, not a cryptographic implementation.
Verification booleans stand for trusted verifier interfaces and must never
be populated by an untrusted solver or caller in a production integration.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import Mapping


class State(str, Enum):
    UNTRUSTED = "UNTRUSTED"
    REJECTED = "REJECTED"
    ADMITTED = "ADMITTED"
    EVALUATED = "EVALUATED"
    ABSTAINED = "ABSTAINED"
    ATTESTED = "ATTESTED"


class Verdict(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ABSTAIN = "ABSTAIN"


REQUIRED_ADMISSION_CHECKS = frozenset({
    "contract_authorized",
    "schema_valid",
    "evidence_authorized",
    "evidence_bound_to_contract",
    "revision_valid",
    "fresh_run",
    "interpretations_nonempty",
})


@dataclass(frozen=True)
class RunIdentity:
    run_id: str
    contract_digest: str
    contract_revision: str
    evidence_digest: str
    evidence_revision: str
    execution_digest: str
    trust_policy_digest: str
    nonce: str

    def complete(self) -> bool:
        return all(type(value) is str and bool(value.strip()) for value in (
            self.run_id, self.contract_digest, self.contract_revision,
            self.evidence_digest, self.evidence_revision, self.execution_digest,
            self.trust_policy_digest, self.nonce,
        ))


@dataclass(frozen=True)
class Certificate:
    run_id: str
    contract_digest: str
    evidence_digest: str
    execution_digest: str
    verdict: Verdict
    proposition_digest: str
    checker_verified: bool

    def matches(self, identity: RunIdentity, verdict: Verdict) -> bool:
        return (
            self.run_id == identity.run_id
            and self.contract_digest == identity.contract_digest
            and self.evidence_digest == identity.evidence_digest
            and self.execution_digest == identity.execution_digest
            and self.verdict is verdict
            and bool(self.proposition_digest)
            and self.checker_verified is True
        )


@dataclass(frozen=True)
class Attestation:
    run_id: str
    contract_digest: str
    contract_revision: str
    evidence_digest: str
    evidence_revision: str
    execution_digest: str
    trust_policy_digest: str
    nonce: str
    verdict: Verdict
    signer_key_id: str
    signature_verified: bool
    key_trusted: bool
    policy_valid: bool

    def matches(self, identity: RunIdentity, verdict: Verdict) -> bool:
        return (
            self.run_id == identity.run_id
            and self.contract_digest == identity.contract_digest
            and self.contract_revision == identity.contract_revision
            and self.evidence_digest == identity.evidence_digest
            and self.evidence_revision == identity.evidence_revision
            and self.execution_digest == identity.execution_digest
            and self.trust_policy_digest == identity.trust_policy_digest
            and self.nonce == identity.nonce
            and self.verdict is verdict
            and bool(self.signer_key_id)
            and self.signature_verified is True
            and self.key_trusted is True
            and self.policy_valid is True
        )


@dataclass(frozen=True)
class Run:
    identity: RunIdentity
    state: State = State.UNTRUSTED
    verdict: Verdict | None = None
    certificate: Certificate | None = None
    attestation: Attestation | None = None
    reason: str | None = None


def admit(run: Run, checks: Mapping[str, object]) -> Run:
    """Admit only if the exact mandatory check set is literally True."""
    if run.state is not State.UNTRUSTED:
        raise ValueError("ILLEGAL_TRANSITION:ADMIT_REQUIRES_UNTRUSTED")
    if not run.identity.complete():
        return replace(run, state=State.REJECTED, reason="INCOMPLETE_RUN_IDENTITY")
    if set(checks) != REQUIRED_ADMISSION_CHECKS:
        return replace(run, state=State.REJECTED, reason="ADMISSION_CHECK_SET_MISMATCH")
    if any(type(checks[name]) is not bool or checks[name] is not True
           for name in REQUIRED_ADMISSION_CHECKS):
        return replace(run, state=State.REJECTED, reason="ADMISSION_CHECK_FAILED_OR_UNKNOWN")
    return replace(run, state=State.ADMITTED, reason=None)


def evaluate(run: Run, verdict: Verdict, certificate: Certificate | None = None) -> Run:
    """Evaluate admitted evidence; absent or mismatched proof becomes ABSTAIN."""
    if run.state is not State.ADMITTED:
        raise ValueError("ILLEGAL_TRANSITION:EVALUATE_REQUIRES_ADMITTED")
    if verdict is Verdict.ABSTAIN:
        return replace(run, state=State.ABSTAINED, verdict=Verdict.ABSTAIN,
                       certificate=None, reason="NON_DECISIVE_JUDGMENT")
    if certificate is None or not certificate.matches(run.identity, verdict):
        return replace(run, state=State.ABSTAINED, verdict=Verdict.ABSTAIN,
                       certificate=None, reason="CERTIFICATE_MISSING_INVALID_OR_MISMATCHED")
    return replace(run, state=State.EVALUATED, verdict=verdict,
                   certificate=certificate, reason=None)


def attest(run: Run, attestation: Attestation) -> Run:
    """Attest a verified decisive result or an explicit ABSTAIN record."""
    if run.state not in {State.EVALUATED, State.ABSTAINED}:
        raise ValueError("ILLEGAL_TRANSITION:ATTEST_REQUIRES_EVALUATED_OR_ABSTAINED")
    if run.verdict is None:
        return replace(run, reason="MISSING_VERDICT")
    if run.verdict in {Verdict.PASS, Verdict.FAIL}:
        if run.certificate is None or not run.certificate.matches(run.identity, run.verdict):
            return replace(run, reason="DECISIVE_CERTIFICATE_NOT_VERIFIED")
    if not attestation.matches(run.identity, run.verdict):
        return replace(run, reason="ATTESTATION_INVALID_OR_IDENTITY_MISMATCH")
    return replace(run, state=State.ATTESTED, attestation=attestation, reason=None)


def valid_attested_record(run: Run) -> bool:
    """Check the model's release-gate invariant for an ATTESTED record."""
    if run.state is not State.ATTESTED:
        return True
    if run.verdict is None or run.attestation is None:
        return False
    if not run.identity.complete() or not run.attestation.matches(run.identity, run.verdict):
        return False
    if run.verdict in {Verdict.PASS, Verdict.FAIL}:
        return run.certificate is not None and run.certificate.matches(run.identity, run.verdict)
    return run.verdict is Verdict.ABSTAIN
