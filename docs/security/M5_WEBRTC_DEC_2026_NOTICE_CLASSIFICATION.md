# M5 M159/M160 — provisional NOTICE text classification, 2026-12-03

RESEARCH ONLY. No redistribution approval, final SPDX package conclusions or binary link closure. Shared exact generated NOTICE: 202764 bytes, SHA-256 `5a1e540270fef7b87844cc78d198025f9943f1d46bb5f356cd79cf158a7c0ef1`. All 33 sections manually screened from original producer archive; preserve all verbatim notices, including conditions/disclaimers. This is classification of **observed text**, not a claim that every applicable license of shipped code was obtained. Each final SPDX concluded expression remains NOASSERTION until exact source/build/link evidence is reviewed.

| Component | Observed terms / provisional family | Specific follow-up |
|---|---|---|
| webrtc | BSD-3-Clause | root LICENSE/PATENTS; WebKit terms and patches separately |
| abseil-cpp | Apache-2.0 | actual source pin, full license/notice |
| android_sdk | Apache-2.0 | Android code attribution; identify actual compiled files |
| boringssl | Apache-2.0, Go BSD-style additional text | root LICENSE; distinguish linked code and tool-only terms, retain all |
| compiler-rt | Apache-2.0 WITH LLVM-exception; legacy LLVM and MIT/BSD terms | actual compiler/runtime object origin and applicable legacy terms |
| cpu_features | Apache-2.0 and Android BSD-style text | root file and subcomponent scope |
| dav1d | BSD-2-Clause | COPYING at exact pin |
| fft | custom permissive Olesen grant | retain unaltered text in product and supporting docs; contribution wording |
| fiat | Apache-2.0 short-form header | provide full Apache license; exact generated code origin |
| g711 | public-domain dedication by author | preserve statement, determine jurisdiction/source scope |
| g722 | public-domain statement limited to Underwood contributions; CMU 1993 attribution | original CMU/Bellcore grant unresolved; no whole-component public-domain conclusion |
| jni_zero | BSD-3-Clause | Chromium revision / source path and JNI generated closure |
| libaom | BSD-2-Clause, separate patent terms | exact LICENSE and PATENTS; patent grant scope |
| libc++ | Apache-2.0 WITH LLVM-exception; legacy terms | actual linked runtime objects |
| libc++abi | Apache-2.0 WITH LLVM-exception; legacy terms | actual linked runtime objects |
| libjpeg_turbo | IJG, BSD-3-Clause, zlib-related terms | exact README.ijg; retain required binary documentation attribution; TurboJPEG API scope |
| libsrtp | BSD-3-Clause | exact LICENSE, crypto dependency closure |
| libunwind | Apache-2.0 WITH LLVM-exception; legacy terms | actual linked runtime objects |
| libvpx | BSD-3-Clause | exact LICENSE/PATENTS |
| libyuv | BSD-3-Clause | exact root LICENSE/PATENTS reviewed; grant limited to Google's necessary claims, litigation termination |
| llvm-libc | Apache-2.0 WITH LLVM-exception; legacy terms | exact source and runtime origin |
| ooura | custom permissive grant, commercial use allowed | retain attribution/reference for modifications |
| opus | BSD-3-Clause plus separate royalty-free patent terms | actual pinned source and patent conditions |
| perfetto | Apache-2.0 and additional BSD-style terms | exact source license and subcomponent mapping |
| pffft | FFTPACK/UCAR permissive BSD-style terms | preserve exact text; confirm SPDX identifier rather than guess |
| protobuf | BSD-3-Clause | distinguish C++ runtime from unrelated protobuf-javascript DEPS pin |
| rnnoise | BSD-3-Clause | exact source and attribution |
| rust/cxx/v1 | Apache-2.0 text | exact crate version and selected licensing option |
| rust/foldhash/v0_2 | Zlib | exact crate version |
| rust_stdlib | Apache-2.0 and MIT texts | exact toolchain, stdlib object inventory, actual licensing options |
| sframe | BSD-2-Clause and MIT (GSL lite) | exact source and included headers |
| spl_sqrt_floor | public-domain correspondence | preserve original statement; no inferred CC0 license |
| zlib | Zlib | exact source and origin |

## New verified evidence

Run 47072048785 2/2 SUCCESS, five offline tests per job. Independently downloaded both original JSON ZIPs 15703916608 (SHA-256 79e4d0b6a5cd0a589f568df128f6ce16ca30f859a91ccd831f39cb9f08372c8a) and 15702842366 (SHA-256 68eb3359db30cbfc53293a0dc3657828afaca9708b683836cf4d3fee50d07868), CRC and bounded single JSON member PASS. Important correction: actual DEPS archive shows M159 19 selected declarations, 17 Git pins; M160 18 declarations, 16 Git pins, libunwindstack absent. The job log represented 19 for M160; use verified archive, retain discrepancy as evidence-integrity follow-up. Common pins differ for ten declaration paths, including BoringSSL, dav1d, libaom, libvpx and LLVM components. LLVM and Rust toolchain entries are not resolved by literal Git parser. No linkage inference. M160 JAR contains zero kotlin/ class entries and zero .kotlin_module entries, matching M159; not proof of no external references.

Exact libyuv commit 1e2e3a35993609da1d89ac170b907719d555f4b3 (1974) for both candidates. Primary source: https://chromium.googlesource.com/libyuv/libyuv/+/1e2e3a35993609da1d89ac170b907719d555f4b3 . Commit itself corrects signed height overflow guard (landed 2026-10-12). Exact convert.cc blob cc93155b1177e68baf8fb4b2b97487761601936c: I422ToI420 delegates to I4xxToI420; helper checks return from first ScalePlane and returns final result, so direct markers all false in prior probe did not mean missing handling. Exact ScalePlane source rejects width >32768, height outside signed +/-32767. The later November HalfPlane change is not in this pinned version. M160 version-conditional I422 regression tests select older branch; need actual test execution and compiled linkage. Exact libyuv LICENSE BSD-3-Clause and PATENTS reviewed (https://chromium.googlesource.com/libyuv/libyuv/+/1e2e3a35993609da1d89ac170b907719d555f4b3/PATENTS). Preserve patent grant terms; no global patent clearance.

For g722, upstream historical LICENSE (https://webrtc.googlesource.com/src/+/1deb4f8adeac3cce9565c4a22ad17fa644893e18/modules/third_party/g722/LICENSE) and independent downstream history (https://github.com/sippy/libg722) corroborate attribution and limited dedication, not the original CMU grant. Disabling codec negotiation alone would not remove distributed code. Prefer obtaining actual source grant or rebuilding without affected component if necessary; no unapproved production build.

## Narrow follow-up

Existing dependency workflow gains a third research scope for exact declared root licenses of 14 components plus WebRTC root and g722 files, with strictly reviewed origins, bounded retrieval, per-file hashes, normalized complete-text inclusion comparison against exact shared NOTICE, and NOASSERTION for every conclusion. Retrieval errors fail evidence collection, text mismatch is not a license verdict. Missing source files/pins remain explicit. Full native link map, package-level license obligations, and independent source-to-binary proof still open. Libyuv check now follows delegated helper and scale guard. M158 failure reason printed without weakening existing gate. Seven offline DEPS regressions pending. No new standalone workflow or production edits.

Prior CI JNI harness failed Maven Central HTTP 429; comparator status still pending at time of review, M158 strict gate failed. CVE-121129 still unresolved. #88 OPEN; #172 DRAFT. No JNI, microphone, TURN, OCI, production WebRTC, release or M6.

## Exact-head license-roots follow-up (2026-12-03)

Head `3b29c77de5bb4e3356ea2a2e8bf54dbf49a0d991`: run 47076174282 all three scopes SUCCESS. License-roots artifact 15705573602, service digest `83ca930cb0635ab1ae924c0dd64202a8b43d90035a7b5dff19a1bd5b275a8c81`; inspected complete JSON printed by job 144147878948 (archive bytes not independently revalidated in this pass). 48 rows, 24 per candidate, zero retrieval errors, 30 normalized complete-text matches, 18 nonmatches. All 24 corresponding file hashes agree between M159 and M160, despite differing source revisions. Per candidate the nine nonmatches: dav1d COPYING, libjpeg_turbo README.ijg, WebRTC/libaom/libvpx/libyuv PATENTS, and the three entire g722 source files (not license texts; no inference of missing license from code not appearing in NOTICE). G722 LICENSE itself matches, including limited dedication and CMU attribution. Preserve patent texts and assess IJG binary-documentation attribution; compare the exact generator-selected dav1d wrapper license rather than assume COPYING omission violates a grant. No final SPDX or link closure.

PJSIP 2.17 documents a G.722 implementation from the historical CMU FTP directory as public domain (https://docs.pjsip.org/en/2.17/overview/license_3rd_party.html#g-722-codec). This is secondary evidence for an implementation of uncertain correspondence, not an original CMU/Bellcore grant for the exact shipped code. The upstream historical WebRTC attribution and Sippy lineage do not resolve that gap. CVE-2026-121129 Chromium issue https://issues.chromium.org/issues/577403757 currently exposes only sign-in; NVD identifies the Chrome fix threshold 157.0.8103.38 (https://nvd.nist.gov/vuln/detail/CVE-2026-121129), not the exact WebRTC fix. Keep OPEN.

The missing direct dependency names can reside inside the split Chromium third_party repository (example historical DEPS https://webrtc.googlesource.com/src/+/c898c82884bb0e3dc2540d2a02c7835f03391984/DEPS). Expand the existing bounded probe to inspect the exact pinned generator mapping and resolve its explicitly allowlisted extra paths using the longest declared DEPS mount. Unknown nested/non-Git mounts are reported separately and never silently replaced by the parent tree. Additional local WebRTC license paths and Fiat's BoringSSL nested license are reviewed; actual exact-head retrieval is pending, no license conclusion. Rust toolchain files still require actual toolchain package provenance; declared build inputs do not establish linked objects. No production changes.

## Expanded generator and dependency evidence

Exact HEAD `198d8ca45416fbc8fb8b92210f34276aa35c9f64`, run 47083516912 3/3 SUCCESS; 9 offline regressions. Independently downloaded artifact 15707733680, 4230 bytes, SHA-256 `ad37ad7ef25e297d9ca3fbfeb68150e6806a3475181e1d98e83d67adfab698e3`, CRC and bounded single JSON member PASS. 80 rows, 62 full normalized matches, 18 nonmatches (same nine per candidate as above), 40/40 corresponding source hashes identical; no retrieval errors. **31/33 NOTICE sections per candidate have at least one complete normalized source license match**, not 31/33 legally cleared. dav1d wrapper LICENSE matches; raw COPYING still differs, assess author/terms coverage. G722 full-file and leading-comment comparisons are false, root LICENSE matches; original CMU grant remains unresolved. M159 generator SHA `cfc24442429f83e5e7e73380a731c8950952646783b5db533dd41010dcfc6f88`; M160 `c7acd66640e2e9fdc388b794f788bb201e08c2b407af7e52e9e602bca22dbf92`. M160 parent third_party pin 25b02f67ef06630fe75ed7aac886333f3e48099e. Both SFrame nested mounts explicitly unresolved, Rust stdlib toolchain still missing. Historical upstream DEPS https://webrtc.googlesource.com/src/+/refs/heads/main/DEPS establishes Cisco SFrame Gitiles origin; now allow exactly that mount and LICENSE, resolve revision only from exact candidate DEPS. No historical pin substitution. Capture bounded GCS object declarations for Rust/LLVM from candidate DEPS (bucket, name, size, SHA256, generation, condition); no archive download or execution, no evaluated conditions, no claim of actual producer usage. Rust stdlib generator paths are Apache-2.0.txt and MIT.txt under rustc/licenses (upstream change https://webrtc.googlesource.com/src/+/d6d8d973b7da280c669665598c4f441219927a69). Need exact Linux producer archive and actual runtime object closure.

JNI harness retry of 47076173839 and exact-head 47083519349 both SUCCESS; no physical execution. M158 strict red gate unchanged. New tests and exact HEAD pending. Final SPDX NOASSERTION, no redistribution/native approval.
