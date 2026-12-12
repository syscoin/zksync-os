# Development SHRINCS claim verifier

This local copy comes from [the pinned AppliedPQC/shrincs-rs revision](https://github.com/AppliedPQC/shrincs-rs/tree/0ba917d9f0a9989d033d9fc2a31b97de9e1de35f). It carries the no_std/alloc changes and the eight zero bytes before the counter in H_grind from the corrected guest implementation, aligned with [draft 0dc3bf32](https://github.com/SHRINCS/shrincs-bip/tree/0dc3bf328c2e20527e726a8b09f76b4613740c7e). The feature only exposes the SHA-256 suite. The vendored sources are CC0.
