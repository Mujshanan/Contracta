# Contracta Semantics — v0.1

Let (X,d) be a metric space and D a nonempty subset of X. T is a contraction on D with factor q when:

1. 0 <= q < 1;
2. T is defined for every x in D;
3. T maps D into D;
4. for every x,y in D, d(T(x),T(y)) <= q*d(x,y).

The self-map condition and pairwise inequality are separate obligations. When the required completeness and non-emptiness preconditions also hold, the Banach fixed-point theorem gives a unique fixed point in D. Contracta must represent these preconditions explicitly.

## Local and global claims

A global claim quantifies over the entire declared domain. A local claim identifies its region and must establish that the iteration remains there. A bound measured only on a sample set is empirical evidence, not a local theorem.

## Learned operators

A learned operator's identity includes its model artifact digest, exported graph or architecture identity where available, preprocessing and postprocessing, inference runtime, precision, device/backend configuration, and parameters affecting inference. Changing an identity-bearing item invalidates evidence tied to the previous operator.

## Finite precision

A real-arithmetic contraction claim does not automatically establish contraction of a finite-precision implementation. Contracta distinguishes the ideal mathematical operator, implemented numerical operator, and observed execution. Rounding, quantization, clipping, overflow, underflow, and nondeterministic kernels may matter.

## Verdicts

- PASS: every required obligation is discharged at the requested assurance level.
- FAIL: at least one required obligation is refuted within supported semantics.
- ABSTAIN: evidence is insufficient, unsupported, inconclusive, or numerically unreliable.

Timeouts, parser recovery, missing artifacts, unsupported operators, and tool exceptions cannot produce PASS.
