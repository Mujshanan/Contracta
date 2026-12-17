import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from contracta_sc01 import (
    ContractaSC01Error,
    canonical_ast_bytes,
    contract_digest,
    parse_contract_body,
    sign_contract_body,
    verify_signed_contract,
)

BODY = """¶1.0 identity:
¶1.1 ├── name: bar-step-check
¶1.2 ├── version: 1
¶1.3 ├── formatter: 1
¶1.4 ├── signer: mujshanan
¶1.# └── semantics: bounds=as-written; equality=passes; evaluation=first-match
¶2.0 evidence:
¶2.1 ├── curr_norm: [0, 1000000]
¶2.2 ├── prev_norm: [0, 1000000]
¶2.3 ├── residual: [0, 1000]
¶2.4 ├── noise: [0, 1000]
¶2.# └── scale: [1, 100]
¶3.0 rules:
¶3.1 ├── if residual > 500 -> FAIL
¶3.2 ├── if noise > 100 -> ABSTAIN
¶3.3 ├── if curr_norm <= 1/2 * prev_norm -> PASS
¶3.# └── else -> FAIL
¶4.0 loop:
¶4.1 ├── max_steps: 100
¶4.2 ├── continue_on: ABSTAIN
¶4.# └── track_digests: contract, closure, payload
¶5.0 guarantees:
¶5.1 ├── changed_contract: withdraw_prior_verdicts
¶5.# └── no_verdict_without_valid_signature: true
§ END CONTRACT
"""


class SignedContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = Ed25519PrivateKey.generate()
        cls.signed = sign_contract_body(BODY, cls.key)
        pub = cls.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        cls.fingerprint = "sha256:" + hashlib.sha256(pub).hexdigest()

    def test_valid_signed_contract_verifies(self):
        result = verify_signed_contract(self.signed, self.fingerprint)
        self.assertEqual(result.ast["identity"]["signer"], "mujshanan")
        self.assertEqual(result.ast["loop"]["max_steps"], 100)

    def test_independent_fingerprint_is_mandatory(self):
        with self.assertRaises(ContractaSC01Error):
            verify_signed_contract(self.signed, "sha256:" + "0" * 64)

    def test_contract_mutation_fails_hash_or_signature(self):
        changed = self.signed.replace("residual > 500", "residual > 501", 1)
        with self.assertRaises(ContractaSC01Error):
            verify_signed_contract(changed, self.fingerprint)

    def test_homoglyph_and_zero_width_rejected(self):
        for changed in (
            self.signed.replace("residual", "residuaI", 1),
            self.signed.replace("¶3.1", "¶3.1\u200b", 1),
        ):
            with self.subTest(changed=changed[:40]):
                with self.assertRaises(ContractaSC01Error):
                    verify_signed_contract(changed, self.fingerprint)

    def test_trailing_space_and_crlf_rejected(self):
        for changed in (
            self.signed.replace("signer: mujshanan", "signer: mujshanan ", 1),
            self.signed.replace("\n", "\r\n"),
        ):
            with self.assertRaises(ContractaSC01Error):
                verify_signed_contract(changed, self.fingerprint)

    def test_clause_renumbering_rejected(self):
        changed = self.signed.replace("¶2.3", "¶2.9", 1)
        with self.assertRaises(ContractaSC01Error):
            verify_signed_contract(changed, self.fingerprint)

    def test_empty_interval_rejected(self):
        changed_body = BODY.replace("[1, 100]", "(1, 1]", 1)
        with self.assertRaises(ContractaSC01Error):
            parse_contract_body(changed_body)

    def test_oversized_step_limit_rejected(self):
        changed_body = BODY.replace("max_steps: 100", "max_steps: 100000", 1)
        with self.assertRaises(ContractaSC01Error):
            parse_contract_body(changed_body)

    def test_zero_ratio_denominator_rejected(self):
        changed_body = BODY.replace("1/2", "1/0", 1)
        with self.assertRaises(ContractaSC01Error):
            parse_contract_body(changed_body)

    def test_altered_loop_policy_rejected(self):
        changed_body = BODY.replace("continue_on: ABSTAIN", "continue_on: PASS", 1)
        with self.assertRaises(ContractaSC01Error):
            parse_contract_body(changed_body)

    def test_changed_semantics_rejected(self):
        changed_body = BODY.replace("equality=passes", "equality=fails", 1)
        with self.assertRaises(ContractaSC01Error):
            parse_contract_body(changed_body)

    def test_rule_else_is_mandatory_and_final(self):
        changed_body = BODY.replace("¶3.# └── else -> FAIL", "¶3.4 ├── else -> FAIL")
        with self.assertRaises(ContractaSC01Error):
            parse_contract_body(changed_body)

    def test_key_swap_rejected_by_pinned_fingerprint(self):
        other = Ed25519PrivateKey.generate()
        forged = sign_contract_body(BODY, other)
        with self.assertRaises(ContractaSC01Error):
            verify_signed_contract(forged, self.fingerprint)

    def test_canonical_ast_is_stable_under_mapping_order(self):
        ast = parse_contract_body(BODY)
        reversed_ast = dict(reversed(list(ast.items())))
        self.assertEqual(canonical_ast_bytes(ast), canonical_ast_bytes(reversed_ast))
        self.assertEqual(contract_digest(ast), contract_digest(reversed_ast))


    def test_canonical_unicode_is_nfc_normalized(self):
        composed = {"label": "é"}
        decomposed = {"label": "e\u0301"}
        self.assertEqual(canonical_ast_bytes(composed), canonical_ast_bytes(decomposed))

    def test_canonical_nfc_key_collision_rejected(self):
        with self.assertRaises(ContractaSC01Error):
            canonical_ast_bytes({"é": 1, "e\u0301": 2})

    def test_canonical_float_rejected(self):
        with self.assertRaises(ContractaSC01Error):
            canonical_ast_bytes({"value": 0.5})

    def test_boolean_is_not_integer_in_parser(self):
        changed_body = BODY.replace("version: 1", "version: true", 1)
        with self.assertRaises(ContractaSC01Error):
            parse_contract_body(changed_body)


    def test_committed_signed_sample_verifies(self):
        from pathlib import Path

        root = Path(__file__).resolve().parents[2]
        signed = (root / "experiments/sc01/bar-step-check.signed.contracta").read_text(encoding="utf-8")
        fingerprint = (root / "experiments/sc01/bar-step-check.fingerprint").read_text(encoding="utf-8").strip()
        result = verify_signed_contract(signed, fingerprint)
        self.assertEqual(result.digest, "sha256:a062344667947c414801ac69b833b482661de9c7aa2615a8e1a6bebbaf5d6aa4")
        canonical = (root / "experiments/sc01/bar-step-check.canonical.json").read_bytes().rstrip(b"\\n")
        self.assertEqual(canonical_ast_bytes(result.ast), canonical)


    def test_all_25_adversarial_contract_mutations_rejected(self):
        mutations = [
            ("residual > 500", "residuaI > 500"),
            ("¶3.1", "¶3.1\\u200b"),
            ("signer: mujshanan", "signer: mujshanan "),
            ("\n¶2.0", "\r\n¶2.0"),
            ("curr_norm", "curr_normm"),
            ("¶2.3", "¶2.9"),
            ("¶3.#", "¶3.4"),
            ("¶4.0 loop:", "¶4.0 policy:"),
            ("¶5.#", "¶5.2"),
            ("else -> FAIL", "else -> PASS"),
            ("residual > 500", "residual > 5000"),
            ("noise > 100", "noise > 10"),
            ("scale: [1, 100]", "scale: (1, 1]"),
            ("scale: [1, 100]", "scale: [100, 1]"),
            ("max_steps: 100", "max_steps: 100000"),
            ("max_steps: 100", "max_steps: 0"),
            ("1/2", "1/0"),
            ("[0, 1000000]", "[0, 10000000000]"),
            ("continue_on: ABSTAIN", "continue_on: PASS"),
            ("contract, closure, payload", "payload, closure, contract"),
            ("equality=passes", "equality=fails"),
            ("evaluation=first-match", "evaluation=last-match"),
            ("bounds=as-written", "bounds=inclusive"),
            ("signer: mujshanan", "signer: attacker"),
            ("version: 1", "version: 2"),
        ]
        for old, new in mutations:
            with self.subTest(old=old, new=new):
                self.assertIn(old, self.signed)
                mutated = self.signed.replace(old, new, 1)
                with self.assertRaises(ContractaSC01Error):
                    verify_signed_contract(mutated, self.fingerprint)

if __name__ == "__main__":
    unittest.main()
