# Supplementary upstream Android notices

These texts supplement the embedded archive notices for two exact selected artifacts. They are not a complete redistribution clearance or evidence of source-to-binary reproducibility.

- ZXing core 3.5.4: upstream release tag `zxing-3.5.4`, commit `f651b0a0375676e47144f73397dddff8868b0e4c`, root LICENSE blob `510991edab065c65cbbad6a78355f230542348dc` and NOTICE blob `70d46cb44a1afdc47187c0c7bb1aa213819d435e`. The exact core POM points to parent 3.5.4; the parent declares Apache-2.0. Preserve the full upstream root texts conservatively.
- Guava ListenableFuture 1.0: upstream `v27.0`, commit `a35bfd9ea855539354b783ee74839e384f7af98a`, `futures/listenablefuture1/pom.xml` declares artifact version 1.0. COPYING blob `d645695673349e3947e8e5ae42332d0ac3164cd7`; COPYRIGHT is the exact leading source header of `futures/listenablefuture1/src/com/google/common/util/concurrent/ListenableFuture.java` (blob `33b56d6a1bcdd0cc32092eb42adc8253b221e911`).
- The collector matches exact selected artifact identities and SHA-256 values observed in CI job 147357223259 before including these texts. Changes to the selected bytes require fresh review.

Remaining nested, native, other dependency, and legal acceptance obligations remain open.
