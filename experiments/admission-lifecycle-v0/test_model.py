import unittest

from model import (
    Attestation, Certificate, REQUIRED_ADMISSION_CHECKS, Run, RunIdentity,
    State, Verdict, admit, attest, evaluate, valid_attested_record,
)


def identity(run_id="run-1", evidence_revision="7"):
    return RunIdentity(
        run_id=run_id,
        contract_digest="sha256:contract-a",
        contract_revision="3",
        evidence_digest="sha256:evidence-a",
        evidence_revision=evidence_revision,
        execution_digest="sha256:execution-a",
        trust_policy_digest="sha256:policy-a",
        nonce=f"nonce-{run_id}",
    )


def checks():
    return {key: True for key in REQUIRED_ADMISSION_CHECKS}


def cert(ident, verdict=Verdict.PASS, **overrides):
    fields = dict(
        run_id=ident.run_id,
        contract_digest=ident.contract_digest,
        evidence_digest=ident.evidence_digest,
        execution_digest=ident.execution_digest,
        verdict=verdict,
        proposition_digest="sha256:proposition-a",
        checker_verified=True,
    )
    fields.update(overrides)
    return Certificate(**fields)


def att(ident, verdict=Verdict.PASS, **overrides):
    fields = dict(
        run_id=ident.run_id,
        contract_digest=ident.contract_digest,
        contract_revision=ident.contract_revision,
        evidence_digest=ident.evidence_digest,
        evidence_revision=ident.evidence_revision,
        execution_digest=ident.execution_digest,
        trust_policy_digest=ident.trust_policy_digest,
        nonce=ident.nonce,
        verdict=verdict,
        signer_key_id="verifier-key-1",
        signature_verified=True,
        key_trusted=True,
        policy_valid=True,
    )
    fields.update(overrides)
    return Attestation(**fields)


class LifecycleTests(unittest.TestCase):
    def test_valid_pass_reaches_attested(self):
        ident = identity()
        run = admit(Run(ident), checks())
        run = evaluate(run, Verdict.PASS, cert(ident))
        run = attest(run, att(ident))
        self.assertEqual(run.state, State.ATTESTED)
        self.assertTrue(valid_attested_record(run))

    def test_valid_fail_reaches_attested(self):
        ident = identity()
        run = admit(Run(ident), checks())
        run = evaluate(run, Verdict.FAIL, cert(ident, Verdict.FAIL))
        run = attest(run, att(ident, Verdict.FAIL))
        self.assertEqual(run.state, State.ATTESTED)
        self.assertTrue(valid_attested_record(run))

    def test_abstain_can_be_attested_without_decisive_certificate(self):
        ident = identity()
        run = admit(Run(ident), checks())
        run = evaluate(run, Verdict.ABSTAIN)
        run = attest(run, att(ident, Verdict.ABSTAIN))
        self.assertEqual(run.state, State.ATTESTED)
        self.assertTrue(valid_attested_record(run))

    def test_missing_admission_check_fails_closed(self):
        values = checks()
        values.pop("fresh_run")
        self.assertEqual(admit(Run(identity()), values).state, State.REJECTED)

    def test_unknown_admission_check_fails_closed(self):
        values = checks()
        values["fresh_run"] = None
        self.assertEqual(admit(Run(identity()), values).state, State.REJECTED)

    def test_integer_is_not_boolean_true(self):
        values = checks()
        values["schema_valid"] = 1
        self.assertEqual(admit(Run(identity()), values).state, State.REJECTED)

    def test_solver_claim_without_certificate_becomes_abstain(self):
        ident = identity()
        run = admit(Run(ident), checks())
        run = evaluate(run, Verdict.PASS)
        self.assertEqual(run.state, State.ABSTAINED)
        self.assertEqual(run.verdict, Verdict.ABSTAIN)

    def test_certificate_for_another_run_becomes_abstain(self):
        ident = identity()
        run = admit(Run(ident), checks())
        run = evaluate(run, Verdict.PASS, cert(identity(run_id="run-2")))
        self.assertEqual(run.state, State.ABSTAINED)

    def test_certificate_for_wrong_verdict_becomes_abstain(self):
        ident = identity()
        run = admit(Run(ident), checks())
        run = evaluate(run, Verdict.PASS, cert(ident, Verdict.FAIL))
        self.assertEqual(run.state, State.ABSTAINED)

    def test_untrusted_attestation_does_not_attest(self):
        ident = identity()
        run = admit(Run(ident), checks())
        run = evaluate(run, Verdict.PASS, cert(ident))
        result = attest(run, att(ident, key_trusted=False))
        self.assertEqual(result.state, State.EVALUATED)

    def test_stale_evidence_revision_attestation_does_not_attest(self):
        ident = identity(evidence_revision="8")
        run = admit(Run(ident), checks())
        run = evaluate(run, Verdict.PASS, cert(ident))
        result = attest(run, att(ident, evidence_revision="7"))
        self.assertEqual(result.state, State.EVALUATED)

    def test_wrong_nonce_replay_does_not_attest(self):
        ident = identity()
        run = admit(Run(ident), checks())
        run = evaluate(run, Verdict.PASS, cert(ident))
        result = attest(run, att(ident, nonce="replayed-nonce"))
        self.assertEqual(result.state, State.EVALUATED)

    def test_corrected_revision_requires_new_admission(self):
        rejected = admit(Run(identity()), {**checks(), "schema_valid": False})
        self.assertEqual(rejected.state, State.REJECTED)
        corrected = identity(run_id="run-corrected", evidence_revision="8")
        self.assertEqual(admit(Run(corrected), checks()).state, State.ADMITTED)
        with self.assertRaisesRegex(ValueError, "EVALUATE_REQUIRES_ADMITTED"):
            evaluate(rejected, Verdict.PASS, cert(corrected))

    def test_rejected_state_is_terminal(self):
        rejected = admit(Run(identity()), {})
        with self.assertRaisesRegex(ValueError, "ADMIT_REQUIRES_UNTRUSTED"):
            admit(rejected, checks())

    def test_cannot_attest_before_evaluation(self):
        run = admit(Run(identity()), checks())
        with self.assertRaisesRegex(ValueError, "ATTEST_REQUIRES"):
            attest(run, att(run.identity, Verdict.PASS))

    def test_empty_identity_is_rejected(self):
        ident = identity()
        ident = RunIdentity(**{**ident.__dict__, "nonce": ""})
        self.assertEqual(admit(Run(ident), checks()).state, State.REJECTED)


    def test_forged_attested_record_fails_release_invariant(self):
        forged = Run(identity(), state=State.ATTESTED, verdict=Verdict.PASS)
        self.assertFalse(valid_attested_record(forged))

    def test_model_does_not_authenticate_caller_supplied_verifier_flags(self):
        # Deliberately documents the abstraction boundary: the model accepts
        # verifier booleans as trusted inputs; it is not a production verifier.
        ident = identity()
        run = admit(Run(ident), checks())
        run = evaluate(run, Verdict.PASS, cert(ident, checker_verified=True))
        run = attest(run, att(ident, signature_verified=True,
                              key_trusted=True, policy_valid=True))
        self.assertEqual(run.state, State.ATTESTED)
        self.assertTrue(valid_attested_record(run))


if __name__ == "__main__":
    unittest.main()
