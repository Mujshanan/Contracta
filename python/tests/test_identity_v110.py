"""CTIS-001A canonical identity and end-to-end invalidation tests."""
from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from contracta.identity_v110 import (
    artifact_matches_digest, ast_digest, canonical_ast_bytes,
    key_fingerprint, sign_contract, verify_contract_signature,
)
from test_seeded_adversarial_v110 import adversarial_ast


class CanonicalIdentityTests(unittest.TestCase):
    def test_canonical_ast_bytes_are_stable_and_have_no_trailing_newline(self):
        ast = adversarial_ast()
        first = canonical_ast_bytes(ast)
        self.assertEqual(first, canonical_ast_bytes(copy.deepcopy(ast)))
        self.assertFalse(first.endswith(b"\n"))

    def test_ctis_control_character_and_reverse_solidus_encoding(self):
        ast = adversarial_ast()
        ast["identity"]["title"] = 'line\nquote" slash\\'
        encoded = canonical_ast_bytes(ast)
        self.assertIn(b'"line\\u000aquote\\" slash\\\\"', encoded)

    def test_threshold_mutation_invalidates_signature_verdict_and_proof_binding(self):
        ast_a = adversarial_ast()
        source = b"contracta test source\n"
        private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        public_raw = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        trusted = key_fingerprint(public_raw)
        signature_a = sign_contract(
            private_key, "contracta-test-signer", ast_a, source
        )
        self.assertTrue(
            verify_contract_signature(ast_a, source, signature_a, trusted)
        )

        digest_a = ast_digest(ast_a)
        verdict_a = {
            "contract_ast_digest": "sha256:" + digest_a.hex(),
            "verdict": "PASS",
        }
        proof_manifest_a = {
            "contract_ast_digest": "sha256:" + digest_a.hex(),
            "theorem_id": "contracta_judgment_soundness",
            "proposition_digest": "sha256:" + "1" * 64,
        }

        ast_b = copy.deepcopy(ast_a)
        ast_b["evidence"][0]["max"] = "99"
        digest_b = ast_digest(ast_b)

        self.assertNotEqual(digest_a, digest_b)
        self.assertFalse(
            verify_contract_signature(ast_b, source, signature_a, trusted)
        )
        self.assertTrue(artifact_matches_digest(verdict_a, digest_a))
        self.assertTrue(artifact_matches_digest(proof_manifest_a, digest_a))
        self.assertFalse(artifact_matches_digest(verdict_a, digest_b))
        self.assertFalse(artifact_matches_digest(proof_manifest_a, digest_b))

    def test_untrusted_fingerprint_rejects_otherwise_valid_signature(self):
        ast = adversarial_ast()
        source = b"source\n"
        key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        signature = sign_contract(key, "contracta-test-signer", ast, source)
        self.assertFalse(
            verify_contract_signature(ast, source, signature, bytes(32))
        )

    def test_noncanonical_signature_hex_and_extra_fields_rejected(self):
        ast = adversarial_ast()
        source = b"source\\n"
        key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        signature = sign_contract(key, "contracta-test-signer", ast, source)
        public_raw = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        trusted = key_fingerprint(public_raw)

        uppercase = dict(signature)
        uppercase["sig"] = uppercase["sig"].upper()
        self.assertFalse(verify_contract_signature(ast, source, uppercase, trusted))

        extended = dict(signature)
        extended["unrecognized"] = "must-reject"
        self.assertFalse(verify_contract_signature(ast, source, extended, trusted))


if __name__ == "__main__":
    unittest.main()
