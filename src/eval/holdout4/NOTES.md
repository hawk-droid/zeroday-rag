# holdout4 (blind)

Written 2026-12-06 before the exam2-driven fixes; not looked at during tuning. Run once with the final
configuration. Several vulnerable files contain a check that exists but does not fit the sink (extension
check, unanchored regex, prefix check, partial key block-list, type check after deserialization, size check on
an overflowed product); the three clean files have checks that do fit.
