# Contributing

Contributions that strengthen formal proofs, add Noise modifiers, or expand test coverage are welcome.

## Verification requirements

Every pull request must pass the full CI suite:

- No `unsafe` blocks in `.rt` sources.
- No `proved = False` or `unproved` attributes in `BUILD.bazel`.
- No `axiom` declarations or `?` holes in `.antt` files.
- All targets build and pass `bazel test //...` cleanly under `#![total]`.
- All differential tests against the independent reference oracle pass with zero mismatches.
