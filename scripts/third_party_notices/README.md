# Supplementary upstream Android notices

These texts supplement the embedded archive notices for two exact selected artifacts. They are not a complete redistribution clearance or evidence of source-to-binary reproducibility.

- ZXing core 3.5.4: upstream release tag `zxing-3.5.4`, commit `f651b0a0375676e47144f73397dddff8868b0e4c`, root LICENSE blob `510991edab065c65cbbad6a78355f230542348dc` and NOTICE blob `70d46cb44a1afdc47187c0c7bb1aa213819d435e`. The exact core POM points to parent 3.5.4; the parent declares Apache-2.0. Preserve the full upstream root texts conservatively.
- Guava ListenableFuture 1.0: upstream `v27.0`, commit `a35bfd9ea855539354b783ee74839e384f7af98a`, `futures/listenablefuture1/pom.xml` declares artifact version 1.0. COPYING blob `d645695673349e3947e8e5ae42332d0ac3164cd7`; COPYRIGHT is the exact leading source header of `futures/listenablefuture1/src/com/google/common/util/concurrent/ListenableFuture.java` (blob `33b56d6a1bcdd0cc32092eb42adc8253b221e911`).
- The collector matches exact selected artifact identities and SHA-256 values observed in CI job 147357223259 before including these texts. Changes to the selected bytes require fresh review.

Remaining nested, native, other dependency, and legal acceptance obligations remain open.

## Native Rust root-text supplements

- Both matrix-pickle and matrix-pickle-derive 0.2.3 release tags resolve to `3eb007eae1ca87e3a3683c99a58fd19289abae52`; exact shared root LICENSE blob `f433b1a53f5b830a205fd2df78e2b34974656c7b`. COPYRIGHT preserves all distinct copyright lines observed across the five production Rust files of the two crates.
- jni-sys-macros 0.4.1 release tag `v0.4.1-macros` resolves to `64d77b7a5f119d7b55b4e2c169a4668067ff59e6`; exact root Apache/MIT license blobs `8f71f43fee3f78649d238238cbde51e6d7055c82` and `2008402b8a1299cf118ea38e02116bfcc72e53c3`.
- Collection requires the exact locked registry checksum and clean matching crate `.cargo_vcs_info.json` revision/path before including the supplemental texts. The actual CI crate metadata must confirm this correspondence; these are not reproducible-build attestations.
- r-efi 6.0.0 remains open: the exact upstream release has license declarations but no standalone root license text and is absent from the observed Android normal dependency graphs. No target-membership or legal clearance is inferred.
