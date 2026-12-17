/-!
Contracta admission-to-attestation lifecycle specification (experimental).

This file models verifier outcomes as explicit propositions/booleans. It does
not implement SHA-256, Ed25519, key management, trusted time, or cryptographic
security proofs. It is an initial Lean specification and has not yet been
compiled in the repository's configured Lean toolchain.
-/

namespace Contracta.AdmissionLifecycle

inductive State where
  | untrusted
  | rejected
  | admitted
  | evaluated
  | abstained
  | attested
  deriving DecidableEq, Repr

inductive Verdict where
  | pass
  | fail
  | abstain
  deriving DecidableEq, Repr

structure AdmissionChecks where
  contractAuthorized : Bool
  schemaValid : Bool
  evidenceAuthorized : Bool
  evidenceBound : Bool
  revisionValid : Bool
  freshRun : Bool
  interpretationsNonempty : Bool
  deriving Repr

def AdmissionChecks.valid (c : AdmissionChecks) : Bool :=
  c.contractAuthorized && c.schemaValid && c.evidenceAuthorized &&
  c.evidenceBound && c.revisionValid && c.freshRun &&
  c.interpretationsNonempty

structure CertificateChecks where
  runMatches : Bool
  contractMatches : Bool
  evidenceMatches : Bool
  executionMatches : Bool
  verdictMatches : Bool
  propositionBound : Bool
  checkerVerified : Bool
  deriving Repr

def CertificateChecks.valid (c : CertificateChecks) : Bool :=
  c.runMatches && c.contractMatches && c.evidenceMatches &&
  c.executionMatches && c.verdictMatches && c.propositionBound &&
  c.checkerVerified

structure AttestationChecks where
  runMatches : Bool
  contractMatches : Bool
  contractRevisionMatches : Bool
  evidenceMatches : Bool
  evidenceRevisionMatches : Bool
  executionMatches : Bool
  policyMatches : Bool
  nonceMatches : Bool
  verdictMatches : Bool
  signatureVerified : Bool
  keyTrusted : Bool
  policyValid : Bool
  deriving Repr

def AttestationChecks.valid (a : AttestationChecks) : Bool :=
  a.runMatches && a.contractMatches && a.contractRevisionMatches &&
  a.evidenceMatches && a.evidenceRevisionMatches && a.executionMatches &&
  a.policyMatches && a.nonceMatches && a.verdictMatches &&
  a.signatureVerified && a.keyTrusted && a.policyValid

structure RunRecord where
  state : State
  admitted : Bool := false
  identityConsistent : Bool := false
  certificateVerified : Bool := false
  attestationVerified : Bool := false
  verdict : Option Verdict := none
  deriving Repr

def admit (r : RunRecord) (c : AdmissionChecks) : RunRecord :=
  if r.state != .untrusted then r
  else if c.valid then
    { r with state := .admitted, admitted := true, identityConsistent := true }
  else
    { r with state := .rejected }

def evaluate (r : RunRecord) (v : Verdict) (certificateValid : Bool) : RunRecord :=
  if r.state != .admitted || !r.admitted || !r.identityConsistent then r
  else match v with
    | .abstain =>
      { r with state := .abstained, verdict := some .abstain,
        certificateVerified := false }
    | .pass =>
      if certificateValid then
        { r with state := .evaluated, verdict := some .pass,
          certificateVerified := true }
      else
        { r with state := .abstained, verdict := some .abstain,
          certificateVerified := false }
    | .fail =>
      if certificateValid then
        { r with state := .evaluated, verdict := some .fail,
          certificateVerified := true }
      else
        { r with state := .abstained, verdict := some .abstain,
          certificateVerified := false }

def eligibleForAttestation (r : RunRecord) : Prop :=
  r.state = .evaluated ∨ r.state = .abstained

def decisiveCertificateValid (r : RunRecord) : Prop :=
  match r.verdict with
  | some .pass => r.certificateVerified = true
  | some .fail => r.certificateVerified = true
  | some .abstain => True
  | none => False

structure CanAttest (r : RunRecord) (a : AttestationChecks) : Prop where
  eligible : eligibleForAttestation r
  admitted : r.admitted = true
  identityConsistent : r.identityConsistent = true
  certificate : decisiveCertificateValid r
  attestationValid : a.valid = true

noncomputable def attest (r : RunRecord) (a : AttestationChecks) : RunRecord := by
  classical
  exact if h : CanAttest r a then
    { r with state := .attested, attestationVerified := true }
  else r

theorem attest_when_can_attest (r : RunRecord) (a : AttestationChecks)
    (h : CanAttest r a) : (attest r a).state = .attested := by
  classical
  simp [attest, h]

theorem can_attest_requires_admission (r : RunRecord) (a : AttestationChecks)
    (h : CanAttest r a) : r.admitted = true :=
  h.admitted

theorem can_attest_requires_identity_consistency (r : RunRecord)
    (a : AttestationChecks) (h : CanAttest r a) :
    r.identityConsistent = true :=
  h.identityConsistent

theorem can_attest_requires_valid_attestation (r : RunRecord)
    (a : AttestationChecks) (h : CanAttest r a) :
    a.valid = true :=
  h.attestationValid

end Contracta.AdmissionLifecycle
