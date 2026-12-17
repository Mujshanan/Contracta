# CT-01 / CT-02 — Systems Evidence Acceptance Plan

**Status:** Harness preparation in progress; neither gate is passed.  
**Profile:** Contracta Judgment Language 1.10

## CT-01 — Differential semantic correspondence

### Required execution model

The Python reference evaluator and an independently compiled Lean 4 executable MUST consume the same canonical AST bytes and evidence-envelope bytes. The Lean executable MUST not call Python, import generated Python results, or reuse Python evaluation logic.

The comparison record is the tuple:

- verdict: PASS, FAIL, or ABSTAIN;
- normalized cause code;
- bounds/admission status;
- matched rule identifier (or null).

The cause taxonomy and exact result schema must be frozen before claiming cause parity. Raw diagnostic prose is not a stable cross-language interface.

### Corpus layers

1. Hand-authored normative positive and negative vectors.
2. Seeded adversarial vectors with mutation-coverage assertions.
3. Property-based generated values with shrinking.
4. Metamorphic tests for equivalent and semantically changed contracts.
5. Boundary-directed vectors for scalar bounds, array element bounds, cardinality, denominator safety, rational normalization, aggregation and first-match overlap.

The current Python seeded suite uses five fixed seeds and six modes, with 40 samples per seed/mode: 1,200 deterministic cases. It tests repeatability and fail-closed behavior in Python. It is NOT a Python/Lean differential result because an independently executable Lean evaluator and wire protocol are not yet present.

### Lean oracle process protocol

The future Lean executable shall accept one JSON object per input line and emit exactly one JSON result per line. Standard output is reserved for machine-readable results; diagnostics go to standard error. A nonzero exit, malformed output, timeout, missing result, or extra result is a harness failure—not ABSTAIN and not a parity pass.

The harness must record Lean compiler version, Lean source revision, executable hash, Python revision, corpus digest, seed, sample index, and minimized counterexample.

### CT-01 pass criteria

- Both evaluators process byte-identical canonical AST and evidence.
- All required vectors execute in both implementations.
- Zero mismatches in the complete published corpus.
- Negative paths include ABSTAIN causes and admission/bounds status.
- Independent execution and toolchain provenance are recorded.
- No skipped or unexecuted vectors are counted as passes.

Zero mismatches are empirical falsification-grade evidence, not a proof of universal equivalence.

## CT-02 — End-to-end integrity invalidation

For a baseline contract A, create a deterministic test signature, a verdict envelope, and a proof-artifact manifest, each bound to H_ast(A). Mutate one semantic field to create B.

Required assertions:

1. Canonical AST bytes and H_ast change.
2. A's signature is rejected when checked against B and the same trusted fingerprint.
3. A's stored verdict is rejected as stale when expected digest is H_ast(B).
4. A's stored proof-artifact manifest is rejected by artifact admission when expected digest is H_ast(B).
5. A newly exported theorem manifest identifies H_ast(B), its canonical AST digest, and the corresponding proposition/constant manifest.
6. A proof term is accepted only when theorem identity, proposition digest, environment/toolchain identity and contract digest all match the current manifest.

Do not assert that an old Lean proof term necessarily fails to typecheck. It may still typecheck if the new proposition is identical or logically equivalent. The security property is rejection of an artifact whose identity binding is stale.

The current Python tests exercise items 1–4 with a deterministic Ed25519 test key and digest-bound artifact manifests. They do not yet implement a production verified-contract capability, theorem exporter, or Lean proof-artifact verifier. Items 5–6 remain open.

## Canonicalization invariance matrix

| Change | Expected semantic digest |
|---|---|
| Object insertion order | Unchanged |
| Deep-copy of identical AST | Unchanged |
| Surface whitespace/comment change that compiles to identical AST | Unchanged |
| Threshold, expression, declaration or rule-order change | Changed |
| Evidence declaration change | Changed |
| Language/profile version change | Changed |

Surface equivalence is assessed after parsing. The AST serializer does not strip comments or rewrite source text.

## Current evidence status

| Gate | Status | Evidence |
|---|---|---|
| Python seeded robustness | Implemented | 1,200 deterministic cases |
| CT-01 Python/Lean differential | NOT RUN | Independent Lean evaluator/protocol absent |
| CT-02 AST digest mutation | Implemented | Semantic threshold mutation |
| CT-02 signature invalidation | Implemented | Ed25519 signature bound to source + AST |
| CT-02 stale verdict binding | Implemented at envelope layer | Digest admission check |
| CT-02 stale proof-manifest binding | Implemented at envelope layer | Does not verify a Lean proof term |
| CT-02 theorem exporter binding | OPEN | Exporter not implemented |

## Implementation limitations

- The source-body/trailer split remains unresolved; source digest tests use explicitly supplied source bytes.
- The current signing helper is a deterministic test primitive, not a production signer/key lifecycle service.
- Artifact digest matching is an envelope-level identity check, not a complete execution-record verifier.
- CTIS-001A still requires an independent review and cross-language golden byte vectors before normative freeze.
