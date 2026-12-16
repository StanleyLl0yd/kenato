# Development Toolchain

Current M5 integration branch baseline (published v0.0.4 is unchanged):

- Android Gradle Plugin: 9.4.0
- Gradle Wrapper: 9.7.1
- Kotlin / Compose compiler plugin: 2.4.10 (AGP 9 built-in Kotlin; pinned to the newest release accepted by the currently published CodeQL 2.27.0 manual Kotlin extractor)
- JDK: 25 for Android CI and release build hosts; Kenato application bytecode stays at Java 17 (classfile major 61). The isolated M160 vendor AAR requires JDK25-compatible tooling; it is not enabled for production signing.
- compileSdk: 37
- targetSdk: 37
- minSdk: 26
- Compose BOM: 2026.08.00
- ZXing Core: 3.5.4 (M2 QR encoding only; no scanner SDK)
- Go: 1.27.5 in CI (security release 2026-12-08; fixes GO-2026-7052 and GO-2026-7038 reported by govulncheck on 2026-12-11, in addition to earlier security fixes)
- Protocol Buffers Go runtime: `google.golang.org/protobuf` 1.36.12
- Protocol Buffers compiler: official protoc 33.1 linux-x86_64 ZIP, exact upstream GitHub release asset SHA-256 `f3340e28a83d1c637d8bafdeed92b9f7db6a384c26bca880a6e5217b40a4328b` (CI uses verified single-binary extraction rather than mutable Ubuntu APT mirrors)
- protobuf lint: protolint 0.56.4
- SQLite Go driver: pure-Go `modernc.org/sqlite` 1.63.0
- Go vulnerability scanner: govulncheck `709015412431dd2b5b28a53c06c70bc02d49074c` (2026-09-08 upstream revision; pinned because released v1.1.4 predates Go 1.27 AST support)
- M3 session engine: vodozemac 0.11.2 behind Kenato-owned Rust/JNI crates (published v0.0.4 used 0.10.0; cross-version migration verification remains mandatory)
- native Rust toolchain: 1.96.0
- Android NDK: 28.2.13676358
- cargo-ndk: 4.1.2 (installed with Rust 1.86.0, building the Rust 1.96.0 native crates)
- Rust advisory scanner: cargo-audit 0.22.2, installed with Rust 1.88.0 because that cargo-audit release declares Rust 1.88 as its minimum toolchain; it audits both committed native Cargo lockfiles without changing the crates' Rust 1.96 baseline
- SAST: Semgrep CE 1.172.0 (required PR/main gate)
- CodeQL: Go (`manual`), Java/Kotlin (`manual` with a real Android debug build), Rust (`none`), and GitHub Actions (`none`)
- Kotlin/JVM defense-in-depth: Qodana JVM Community 2026.2.1 (scheduled/manual)
- repository-wide local/CI verification entry point: `make test`

The committed Gradle Wrapper is the authoritative Gradle entry point for local and CI builds. The committed `server/go.mod` and `server/go.sum` are the authoritative Go dependency graph; CI runs `go mod tidy` and requires those files to remain unchanged. The two committed native `Cargo.lock` files are authoritative for their Rust dependency graphs and are audited with the pinned cargo-audit release.

Rust verification must consume those committed lockfiles with `--locked`. Verification workflows must not run `cargo generate-lockfile` or `cargo update` before checking/building the native crates: doing so makes the dependency graph depend on the current registry index and can cause the same source commit to pass a PR and fail a later exact-main push when a newly published semver-compatible transitive release appears. `scripts/verify_ci_supply_chain.py` rejects those mutating Cargo-resolution commands in GitHub Actions verification paths.

The Kotlin 2.4.10 pin is a verification-compatibility constraint, not a product downgrade. The published CodeQL 2.27.0 Java/Kotlin extractor rejects Kotlin 2.4.20 during manual extraction, while buildless `java-kotlin` analysis does not analyze Kotlin source. A Kotlin upgrade must therefore be reviewed together with the pinned CodeQL bundle/action so the required Java/Kotlin gate continues to analyze the actual Kotlin source rather than silently reducing coverage.

The SQLite dependency is intentionally pure Go so `kenato-server` remains cross-buildable for the ARM64 OCI target with `CGO_ENABLED=0`. CI verifies both linux/amd64 and linux/arm64 server builds.

The ZXing dependency is limited to deterministic QR matrix generation for canonical M2 invite URIs. Camera capture/scanning is not introduced by M2.

Release signing material must never be committed. The main-push signed-release pipeline validates the exact source, monotonic version, existing immutable tag/release state, and successful main verification before entering the protected `release` environment. Production signing secrets and certificate trust material remain confined to that environment. The local Kenato bytecode audit runs before key restoration and after the signed build, before packaging/attestation. The pre-approval media guard still runs before key restoration; no M160 production enablement, version change or release authorization is implied.

## Verification baseline

M3 #35 established the repository-wide verification baseline rather than weakening the existing gates. `make test` is the repository-wide contract and covers protobuf/protolint validation, Go module/format/test/race/vet/govulncheck/build checks, both Rust crates' format/check/clippy/test/build/advisory scans, security-policy verification, Gradle Wrapper verification, pinned native JNI build, and Android lint/unit/build/bundle verification.

M4 adds policy verification for the messaging protocol, mailbox, authenticated transport, Android messaging durability/privacy, and server lifecycle. The final M4 audit also pins shared Go/Android server-visible wire vectors and registry-independent Cargo lock verification.

CI also runs focused Android, Go, and protocol jobs. CodeQL analyzes Go, Java/Kotlin, Rust, and GitHub Actions. Java/Kotlin extraction installs the pinned Android SDK/NDK and native Rust tooling, builds the three reviewed JNI ABIs, and runs a real `:android:app:assembleDebug` under manual CodeQL build mode.

Dependency Review is a required PR gate for vulnerability and reviewed license-policy enforcement. Its explicit strong-copyleft deny policy prevents AGPL/GPL dependencies from silently constraining the pre-1.0 licensing decision reserved by ADR 0006; changing that policy requires explicit licensing review.

Semgrep remains a required complementary SAST gate and Qodana remains scheduled/manual JVM/Kotlin defense-in-depth; neither substitutes for the Java/Kotlin CodeQL job.
