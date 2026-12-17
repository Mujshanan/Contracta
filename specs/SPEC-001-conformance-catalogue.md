# SPEC-001 Conformance Catalogue

Status: normative draft inventory. Parser tests cover the implemented subset; deferred layers are identified explicitly.

| ID | Condition | Required result | Layer |
|---|---|---|---|
| LEX-001 | permitted ASCII and glyphs | accept | parser |
| LEX-002 | forbidden § or ± | BAD_GLYPH with UTF-8 byte offset | parser |
| PATH-001 | valid numbered path | accept | parser |
| PATH-002 | malformed/short path | MALFORMED_PATH | parser |
| PATH-004 | sibling group starts outside 0/1 or has a gap | GAP | parser |
| PATH-003 | duplicate path | DUPLICATE_PATH | parser |
| TREE-001 | connector depth matches path | accept | parser |
| TREE-002 | connector depth differs | TREE_MISMATCH | parser |
| TREE-003 | connector-derived parent differs from path parent | TREE_MISMATCH | parser |
| GAP-001 | dense sibling ordinals | accept | parser |
| GAP-002 | missing sibling ordinal | GAP | parser |
| CONT-001 | dangling operator at EOF or before next node | CONTINUATION_ERROR | parser |
| CONT-004 | continuation is not more deeply indented | UNNUMBERED_CLAUSE | parser |
| CONT-005 | open expression at EOF without closing delimiter | CONTINUATION_ERROR | parser |
| CONT-002 | free-standing clause | UNNUMBERED_CLAUSE | parser |
| CONT-003 | indented continuation | preserve LF continuation | parser |
| CAN-001 | blank/guide-line changes | same canonical bytes | canonicalizer |
| CAN-002 | connector presentation changes | same canonical bytes | canonicalizer |
| CAN-003 | hash/signature value changes | same canonical bytes | canonicalizer |
| CAN-004 | public key changes | canonical bytes change | canonicalizer |
| CAN-005 | assignment spacing inside quoted text changes | canonical bytes change | canonicalizer |
| SIG-001 | 128-hex signature | shape accepted; verification not asserted | trailer |
| SIG-002 | 64-hex signature | TRAILER_FORMAT | trailer |
| SIG-003 | valid public key and matching fingerprint | shape accepted | trailer |
| SIG-004 | mismatched fingerprint | TRAILER_KEY_FINGERPRINT | trailer |
| SIG-005 | partial trailer | TRAILER_FORMAT | trailer |
| SIG-006 | supplied digest equals canonical SHA-256 | accept | trailer/canonicalizer |
| SIG-007 | syntactically valid but incorrect digest | TRAILER_HASH_MISMATCH | trailer/canonicalizer |
| SIG-008 | Ed25519 signature generated over canonical bytes by matching private key | verified | crypto verifier |
| SIG-009 | altered or unrelated Ed25519 signature | reject | crypto verifier |
| SIG-010 | parse result has diagnostics or no canonical bytes | reject | crypto verifier |
| SEM-001 | zero denominator | ABSTAIN before ratio | deferred evaluator |
| SEM-002 | missing/nonfinite/out-of-range evidence | ABSTAIN | deferred evaluator |
| SEM-003 | admitted evidence with shortfall | FAIL | deferred evaluator |
| SEM-004 | admitted evidence satisfying first matching rule | PASS | deferred evaluator |

Zero-filled digest/signature values are shape fixtures only. Hash and signature are excluded from canonical identity; public key and key fingerprint are included. A supplied hash is nevertheless checked against the computed canonical digest; an incorrect hash rejects the document. The separate verifier checks Ed25519 over canonical bytes. Successful signature verification does not imply key trust or authorization.

| TRUST-001 | matching key, valid signature, explicit requested scope | TRUSTED | trust policy |
| TRUST-002 | unknown key or malformed policy | ABSTAIN | trust policy |
| TRUST-003 | revoked key | REJECTED | trust policy |
| TRUST-004 | key lacks requested scope | REJECTED | trust policy |
| TRUST-005 | authorized key with invalid signature | REJECTED | trust policy |
| TRUST-006 | duplicate key fingerprint in policy | ABSTAIN | trust policy |
| TRUST-007 | invalid parser result | ABSTAIN | trust policy |

The trust-policy reference layer assumes authenticated external policy provisioning. Its outcomes do not authenticate the policy source, provide trusted time, or prevent replay.

| SIG-011 | caller-constructed result has forged canonical bytes, digest, or key fingerprint | reject | crypto verifier |

| SIG-012 | duplicate trailer paths in caller-constructed result | reject | crypto verifier |
| TRUST-008 | malformed scope collection, including unhashable/non-string members | ABSTAIN without exception | trust policy |
| TRUST-009 | forged caller-constructed parse result | REJECTED or ABSTAIN; never TRUSTED | trust policy |
