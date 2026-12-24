# Audit scoring and coverage

Coverage measures how many of the applicable checks could be evaluated. For example, with eight known results, one
unknown, one error and two checks that do not apply, the coverage is 8/10.

In JSON, the `coverage` object holds `evaluated`, `unknown`, `errors` and `not_applicable`. The denominator is the sum of
the first three. A coverage of 0/0 means that there are no applicable checks.

Each shield computes a weighted average of the known results. OK is worth 100 points, WARN 50 and CRITICAL 0. The
overall score is the average of the shields that have a score, all with the same weight. Both averages are rounded to the
nearest integer, with ties rounded up.

The JSON fields `overall_score` and `shields[].score` hold an integer between 0 and 100, or `null` when there are no
results with a positive weight. The views show “—” in that case. A score of 100 with partial coverage only describes the
checks that could be evaluated.

## States and automation

`aegisctl status` and `aegisctl audit` use the first state of this table that is present, in order of priority.

| JSON state | Meaning | Exit code |
| --- | --- | --- |
| critical | There is a critical result | 2 |
| warn | There is a warning | 1 |
| error | A check failed to run | 3 |
| unknown | There is not enough data to evaluate a check | 3 |
| ok | The applicable checks are satisfactory | 0 |
| notapplicable | There are no applicable checks | 3 |

To detect incomplete audits even when there are warnings or critical results, also look at `coverage.errors` and
`coverage.unknown`.

## Auditing a single shield

With `aegisctl audit --shield network-dns`, the engine runs only the requested shield. The score, the coverage, the state
and the exit code are those of that shield in the terminal, in JSON and in Markdown. The additional BIOS summary is
included in Markdown for the full audit and for `--shield hardware-firmware`.

If the identifier is unknown, the command ends with code 64 before starting the inspection or writing the file given in
`--output`. See the available identifiers with `aegisctl audit --help`.
