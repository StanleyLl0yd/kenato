# 2026-12-03 — current WebRTC source and binary checkpoint (#88)

Research only, exact prior #172 HEAD 4f098ec8bf7c886b579210240f222a9a0ffa87bc.

## Comparator execution

[Run 47052626701](https://github.com/StanleyLl0yd/kenato/actions/runs/47052626701), job 144068070905 SUCCESS, 8 offline tests PASS. Independently downloaded JSON ZIP artifact 15694061979, SHA-256 981dbfb0b022b63706d15fc77d45cba9912a482c19d0bde66dcf41bea39af66f matches API, CRC valid. All four AAR pins, 14/14 required video API class markers, JDK25/AGP/D8 disposable ARM64 build, ELF 16KiB PT_LOAD, RELRO, NOW, non-executable stack, JNI_OnLoad PASS. AAR ELF and APK ELF SHA match for all.

| Candidate | ARM64 ELF bytes | ARM64 SHA-256 | Disposable APK bytes | Java class major | Embedded AAR NOTICE |
|---|---:|---|---:|---:|---|
| M160 | 13459488 | c1698ac13b354f401082d1a18bcb550e2a2cd1e28ee344b0dfc064c5ae177d2b | 14624932 | 69 | yes |
| M159 | 13396792 | 921cb7482f22c3234038a402b3c5bcf5f831a5448a08daaefc0036c1211c7a3e | 14562236 | 69 | yes |
| GetStream M156.0.7 | 13421056 | e13f0f1fa6a5678752f549155b42baeb6a0ad88cae30b9fb72f9a9ecf100a78b | 14602884 | 61 | no |
| webrtc-sdk M150.09 | 12298352 | 8fd2e68d525267d9cfd2d70635b0299d468f5e499d4bb5f3cd388669656be862 | 13414644 | 65 | no |

No NOTICE files were found in any disposable APK by the existing inventory; this is a concrete packaging/legal follow-up, not proof of legal noncompliance in a production package (none exists). No JNI or camera/codec executed.

## M160 producer identity (direct artifact bytes)

Producer commit 0e4ac19e375bd93004d6ea14daeab3f50afcb04d, upstream af168e84bf68c2224eb4646cb142d0552276cf8e. Both original Actions ZIPs downloaded and outer SHA matched metadata. Bounded tar streaming, no filesystem extraction.

- Run 46804169446, artifact 15569545977: ZIP 0c9b4fa38c204e3be423ff126cb78f00f81b47f1319b6f0ea648f265c57c669c; nested SDK tar 104715622 B SHA 8662cd8600582376122f019d7d017f01fb4a8cfab7fc21943192b2a70e2a68e8, AAR 99717e9d7181a86c01aa70d248b4cf5e6d14349fa12268f14a13652bce6fd9b5 (NOT release hash).
- Run 46812764061, artifact 15573706499: ZIP f511bf0d2cad7412911fc1804379c5bab39760b0db261c0b7e0ebbf91319d957; nested SDK tar 104736306 B SHA fd4ffb6690269c34be1196c1c30545aef3e24ecf72d40e211e7bfe49bd8787f4; AAR 64745b4a6b98dd0e57bfc3ea56f15f152a4b2328fbfb0309fdff3b4e6db4fbc5 both exactly match release metadata. Each tar 58264 entries. Both AARs have identical four member byte contents (manifest, classes.jar, ELF, NOTICE) and distinct ZIP timestamps. AAR CRC PASS. Notice bytes match tar NOTICE in both.
- ARM64 readelf: AArch64 ET_DYN, build ID 7581e6fe88289b22, BTI/PAC flags, NOW, NDK r30 note Android API23. DT_NEEDED EGL/dl/m/log/c; no .symtab or debug sections, only .dynsym. Native release identity is proven, not independent source reproducibility or per-CVE machine-code attribution.
- M160 NOTICE 202764 bytes SHA 5a1e540270fef7b87844cc78d198025f9943f1d46bb5f356cd79cf158a7c0ef1; 33 headings, changed vs M158. Rebuild exact linked-component/SPDX mapping; no inherited clearance.

## November security delta

Primary vendor advisory: https://chromereleases.googleblog.com/2026/11/stable-channel-update-for-desktop_01699533288.html . Chrome thresholds alone are not Android AAR applicability evidence.

- CVE-2026-130921 / chromium:513198336: https://webrtc.googlesource.com/src/+/326fd06bb4d93900ed6947205b94cefd2413afca (2026-10-22). Preserve SRTP sessions by enabling RTCP mux before clearing transport. Exact GetStream 3302e8dc source blob pc/jsep_transport.cc 18899b211c71c98c90c9faf2754b92b33b006fef still has legacy ordering; SetRtcpMuxEnabled after ActivateRtcpMux in caller. No equivalent fix established. Core media confidentiality/replay concern even for audio; block this exact candidate pending remediation or defensible non-applicability evidence.
- CVE-2026-130958 / chromium:504552032: https://webrtc.googlesource.com/src/+/f30a911f678645a72c09bb319922f73ee0035411 (2026-10-17). Exact GetStream pool blob 07d3fd00c8de50de4e58e71e799a9cedf4312f93 lacks initialization in all three 10-bit allocation methods, i010/i210 implementation lacks InitializeData. Legacy source fingerprint observed.
- CVE-2026-131086 / webrtc:574312303: https://webrtc.googlesource.com/src/+/3cdeaaaff3ad6dd1a23f6eacc8daacbc1fe14226 plus ad255b4e05288681bb95e861788dc63722c0112e and f7126d621eb47305291a912939d064f9cacdc4fa (2026-10-16). Exact GetStream AV1/VP9/H264 sources lack kMaxFrameSidePixels marker. This checks only one subset of the decoder/conversion/sampler patch series, not complete CVE disposition. Full series and binary applicability OPEN.
- CVE-2026-121129 / chromium:577403757 High remains unresolved; exact fix not found in current search. Do not waive. Existing M158 workflow 47052626633 failed at the recorded old CVE-9962 receiver-retention fingerprint; downloaded artifact 15694412174 confirmed reason, not a new exploit proof. SCTP scope and ToI420 static reports produced successfully.

GetStream release run 44082154093 exact tag source checkout/cached revision 3302e8dc, Android org.webrtc build, Android tests, package and release jobs SUCCESS. Overall FAIL was downstream Swift release trigger, not Android compile. Logs link final-android artifact 14330028872, SHA 6df33877f7f6b1329f2ff0ee780a354e2691a394c0ae23d3bded80b78e3c3a2d; artifact listing now empty and direct download returns 404, so independent original archive identity unavailable. Published AAR separately verified by Kenato comparator. Exact M156.0.7 is now HOLD/REJECT for integration on above source evidence; future patched releases separately review. No proven Android exploit or definitive binary reachability.

## Next reproducible work

Pinned source screen adds a separate research job for four exact commits and three November issues (third issue decoder subset only), explicit legacy/fix/inconclusive results, hashes and per-file retrieval errors. No native approval from green job. The exact M160 upstream commit itself is now confirmed in public Gitiles; direct individual-file browsing was unavailable, so runner retrieval is required. Scope limitations: no automatic equivalent-fix proof, no producer-patch application, no machine-code proof, no exhaustive CVE coverage. New test execution pending. Prioritize M160, keep M159 fallback; M150.09 unreviewed and source retrieval unresolved. Preserve all earlier gates, #172 Draft, #88 OPEN, no production dependency, permission, JNI execution, TURN, OCI or M6 change.

## M159 producer archive and current delivery follow-up

Independently downloaded producer run 46371821984 artifact 15356433917. ZIP 103430820 B SHA256 d460a884ea751f3e2ba5e5e8d1a3472587d71cb58355868406a227fd0b838164, CRC PASS. Bounded nested SDK tar 103940633 B, 57876 entries, 568475346 total declared bytes, no separate .a/.so, build.ninja, args.gn, .rsp or .map. Nested AAR 14905427 B SHA256 211cb5b3c4f3ee329789e50ac60c222d917119d262608cc774e5639f00f90620 exactly matches published release; CRC PASS. ARM64 ELF 13396792 B SHA256 921cb7482f22c3234038a402b3c5bcf5f831a5448a08daaefc0036c1211c7a3e; exact shared 202764-byte NOTICE matches SDK tar and M160. Static strings include AudioEncoderG722Impl, AudioDecoderG722Impl and SFrame markers. Producer G722 compilation and SOLINK already confirmed; no independent source-to-machine-code or link map. M159 is a non-equivalent historical fallback (observer fix delta below), not an approved alternative.

Extend the existing disposable comparator build rather than repeat all AAR downloads or create a new workflow. After baseline API compilation, verify JNI hash against exact AAR; only the two enumerated current Shiguredo candidates get explicit NOTICE asset, APK/AAB rebuild and pinned bundletool API29/34 device-targeted split inspection. Separate enumerated NOTICE profiles preserve historical M157.4 pin. Require exact path/digest/size, stable APK/AAB JNI/DEX inventories and exact ELF across delivery stages. Reports JSON only, no vendor binary publication, device installation, JNI execution or legal UI approval. New offline regression tests and exact-head CI pending.

## Verified current packaging evidence (2026-12-03)

Exact HEAD e1a81be64ae27bade9430d0618200e54b8df36cb, comparator run 47113916432 2/2 SUCCESS, job 144279655798. Original JSON-only ZIP 15724530713 (2736 B, SHA256 0c417af957aece018affe14dc2761a41b7d2861851d8194c2d2bad0a639b2a39) independently SHA256 and CRC checked. M160 baseline APK 14624972 B, explicit NOTICE APK 14662448 B, AAB 7443781 B; M159 baseline APK 14562276 B, explicit NOTICE APK 14599752 B, AAB 7381948 B. Both baseline APKs omit NOTICE, both explicit APKs and AABs preserve exact shared NOTICE (202764 B, SHA256 5a1e540270fef7b87844cc78d198025f9943f1d46bb5f356cd79cf158a7c0ef1). Each API29/API34 ARM64 device-targeted set contains two APKs, exact legal asset and exact pinned JNI ELF, 4 DEX files. Exact AAR native hashes retained through APK/AAB/splits: M160 c1698ac13b354f401082d1a18bcb550e2a2cd1e28ee344b0dfc064c5ae177d2b, M159 921cb7482f22c3234038a402b3c5bcf5f831a5448a08daaefc0036c1211c7a3e. No actual installation, legal UI, full link closure, vendor source attestation, JNI or codec execution. Research packaging gate only; both candidates NOT APPROVED. #88 OPEN, #172 DRAFT.

## Exact M150.09 source retrieval and negative disposition — 2026-12-03

The historical webrtc-sdk/webrtc GitHub REST URL returns HTTP 301 / repository ID 187037554. GitHub browser redirects to https://github.com/livekit/libwebrtc ; repository metadata independently confirms the same ID. Exact release source bcc1cac333ec91dde4fbc7ae5bc92008ed76c85e is accessible there. Comparison https://github.com/livekit/libwebrtc/compare/a545de45259b47dfac5f3635863e47cb601f1bb2...bcc1cac333ec91dde4fbc7ae5bc92008ed76c85e shows 16 commits ahead, 0 behind. All nine previously audited paths retrieved at both exact revisions: eight have identical content and Git blob IDs; SDP source changed but retains the prior ClearChannel, rejected-section and legacy FindByMLineIndex markers. Direct exact M150.09 blob IDs:

| Path | Git blob ID |
| --- | --- |
| modules/rtp_rtcp/source/rtp_format.cc | 5d3c880aff5656d7a8715a14fd9a722250408722 |
| modules/rtp_rtcp/source/rtp_format.h | e329109e82c0062d03b452d18dd0e22307ac10f5 |
| modules/rtp_rtcp/source/rtp_format_h264.cc | ba4f4feb17cac4d3476882839784318a27014a91 |
| modules/rtp_rtcp/source/rtp_packetizer_h265.cc | 0311754394867323a1afd98d262e155fd0a77f18 |
| modules/rtp_rtcp/source/forward_error_correction.cc | 0bb81a8ef0bf0c455f165d4c7e53bc59bc92e8e1 |
| pc/sctp_data_channel.cc | 33321340b2a987d54d8602fa2e47139b3010a119 |
| pc/sdp_offer_answer.cc | a6b18e094541bbf22e10f9c2dbb22400d7b8b2ed |
| pc/peer_connection.cc | a259eb0a0f5392a5e5cd3582c734bd0624daba61 |
| pc/transceiver_list.cc | 5234038681d493051a36f1e81ad2839a4a23cb76 |

Five prior negative source fingerprints remain (CVE-2026-78891, 103631, 106268, 106357, 118328), while CVE-9962 self-retention source fix remains. New November screen: jsep_transport.cc blob 7605a706f29ba1f2a21cdb49ac9562fab73ea094 still clears transports before activating RTCP mux (130921); pool 07d3fd00c8de50de4e58e71e799a9cedf4312f93, i010 59da7fb1147206cafa1cffb333771a16d881a66c and i210 1f7919e3b40e86a82cf820b8f19a11dbe280d483 retain uninitialized 10-bit buffer source fingerprint (130958). AV1 9356dcb545937411427b584cd217103f9827dda5, VP9 0dafd3e2019f91385b839e7adf13f0a7b25ca4b4 and H264 e40ce0ac1f4cfec94268f986907af2e9e5c1532d lack the dimension marker (131086 decoder subset only, full patch series not assessed). Source-level HOLD/REJECT for integration, not evidence of an exploit in the published ELF. Do not inherit prior M150.04 binary evidence.

Producer tag discrepancy resolved: https://github.com/webrtc-sdk/webrtc-build/commit/3029d2c10199bdef1bd53d3942766bf6a26bc4f8 (release-declared merge) and https://github.com/webrtc-sdk/webrtc-build/commit/0878477a2d526675fc85afb07e3202b367de50d4 (tag commit) both point to exact Git tree f0396ac304bc829a49a21ed6e7c5ac123e8624b6. Root VERSION confirms bcc1cac333ec91dde4fbc7ae5bc92008ed76c85e and 150.7871.09. New producer layout uses scripts/build.py, not old build/run.py. Its ANDROID_PATCHES list is add_license_dav1d.patch (d11a413511782088a551b5e62d53e391d74d5247; license generator), android_webrtc_version.patch (d975ac63d1e569e28f64a74cd1f29f64fd66273b; Android BUILD.gn), fix_mocks.patch (d7a792465973d2d2150046ca5e3daf34a725738b; mock audio header). No direct modifications to these 16 source paths. Android common GN still declares rtc_use_h264=false. These are exact recipe observations; actual producer logs, release AAR archive binding and compilation/link evidence remain unverified for .09. Release remains NOT APPROVED. Latest GetStream release still 156.0.7; latest Shiguredo still M160, no promoted candidate.

Reproducible change in existing November source screen: canonical livekit/libwebrtc URL at unchanged exact source commit, nine extra allowlisted paths only for M150.09, reuse strictly the existing M150.04 source predicates (not its producer/binary evidence). Report missing or changed fingerprints as inconclusive; successful negative evidence does not mean vendor clearance. Added offline tests for canonical pin, candidate path isolation, five legacy findings and incomplete/changed inputs. No new standalone workflow, no runtime JNI, no new production dependency. Existing M150.04 strict audit unchanged. Exact-head test run pending.

## M160 Environment ownership follow-up

Existing independently verified teardown artifact 15727009577: upstream Java PeerConnectionFactory.java:265–297 constructs Environment once, passes env.ref() to native factory, ADM and optional AudioProcessing, then closes Java wrapper. Original native factory passes deps.env (pc/peer_connection_factory.cc:69–94) to both context and factory; per-PC EnvironmentFactory derives from it, optionally sets per-PC field trials and event log, and constructs the default allocator with the resulting environment (:283–318). Replayed publisher JNI source instead calls CreateEnvironment twice in CustomPeerConnectionFactory (:260–270), disregarding dependencies.env assigned at :328; allocator is constructed with a third Environment (:592–602) before factory dispatch. This is a concrete source-level dependency-injection divergence, not a proven UAF or demonstrated field-trial/log behavior. The exact four additional Environment files are pending fresh CI; direct Gitiles access and the exact upstream SHA in GitHub mirror were unavailable. Do not infer their exact contents from historical public source. The prior 03fc4626 cohort remained entirely queued during this review; fresh CI required. M160 HOLD; M159 historical reserve only. G722 grant, actual link closure, CVE-121129 and independent/physical acceptance remain open. No production changes, #172 DRAFT, #88 OPEN.
