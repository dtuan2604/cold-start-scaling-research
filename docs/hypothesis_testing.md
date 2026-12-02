# Formal Phase 4 Hypothesis Tests

## Status

These tests are a **post-collection inferential extension** of the frozen Phase 4
analysis. The directional scientific hypotheses were documented before the
replacement campaign, but the exact statistics and multiplicity rule below were
formalized after data collection. They must not be described as preregistered tests.

## Final interpretation decision

The final research report is organized around the project's research question, not
around confirmatory null-hypothesis rejection. H1 and H2 remain useful
mechanism-based expectations, while the tests below are retained only as a
reproducible sensitivity appendix. Their p-values must not be used as the main basis
for claiming that an expectation was proved, disproved, or formally confirmed.

This decision follows from the experimental replication level: only five trace seeds
are independent units. The exact reference distribution therefore contains just 32
sign assignments, the smallest one-sided p-value is 0.03125, the smallest two-sided
p-value is 0.0625, and no H1 result can survive Holm correction across H1/H2 at a 5%
family-wise threshold. Additional packets or flows within the same five seeds do not
create additional independent repetitions.

The independent experimental unit is the trace seed (`n=5`). Packets, flows, RTT
conditions, and the 180 container runs are not treated as independent repetitions.
Both tests use the overload-plus-recovery correct/on-time outcome or the matched-flow
latency summaries already produced by the frozen primary analysis.

## H1: duration relative to readiness

For strategy \(s\), duration \(d\), RTT \(r\), and seed \(k\), let
\(e_{s,d,r,k}\) be the paired correct/on-time effect of the scaling strategy minus
S0. Durations 4, 8, and 15.5 seconds are below measured steering readiness; 31
seconds is above it.

For each seed, define the primary contrast as the average across S1 and S2 of:

`effect at 31 s − mean effect at 4, 8, and 15.5 s`,

after averaging the effects over the three RTT conditions.

- **H01:** The mean long-minus-short scaling-benefit contrast is less than or equal
  to zero.
- **H1:** The mean long-minus-short scaling-benefit contrast is greater than zero.

This is an interaction contrast: it tests whether the benefit of scaling changes
when the burst outlasts readiness. Strategy-specific S1 and S2 contrasts are
reported as sensitivity analyses rather than additional primary hypotheses.

## H2: additional-crossing RTT slope

For each duration and seed, regress the block-median matched-flow S1-minus-S2 p95
latency gap on the three **measured** RTT floors. Average the four duration-specific
slopes within each seed.

- **H02:** The mean S1-minus-S2 latency-gap slope is less than or equal to zero.
- **H2:** The mean S1-minus-S2 latency-gap slope is greater than zero.

This directly tests the directional prediction that S1's additional crossing causes
its matched-flow latency penalty to grow faster with RTT.

## Test and decision rules

For each primary hypothesis, enumerate all `2^5 = 32` sign assignments of the five
seed statistics. The one-sided exact p-value is the fraction of sign assignments
whose mean is at least as large as the observed mean. This paired sign-flip test
requires the seed statistics to be independent and sign-exchangeable under the
zero-effect null. Use `alpha = 0.05`.

Report all of the following:

- the exact one-sided p-value for the pre-existing directional prediction;
- the exact two-sided p-value as a sensitivity result;
- a conventional two-sided t interval as a parametric sensitivity result;
- the unadjusted per-hypothesis decision; and
- Holm-adjusted p-values across the H1/H2 primary family.

With only five seeds, the smallest attainable exact one-sided p-value is `1/32 =
0.03125`. Consequently, no result can remain below 0.05 after Holm correction across
two primary hypotheses. This limitation must accompany the results.

These are historical sensitivity decision rules, not the final study's primary
decision framework. The main report should emphasize observed effects, uncertainty,
resource costs, readiness timing, and the limits of generalization.

## Reproduction

```sh
python scripts/test_hypotheses.py --matrix-id phase4-main-r2
```

The command verifies the frozen hashes of `paired_effects.csv` and
`h2_block_metrics.csv`, then writes a separate, checksummed package under
`results/phase4-main-r2/analysis/hypothesis-tests/`. It does not rewrite the primary
analysis.
