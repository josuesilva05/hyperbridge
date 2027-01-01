# Third-Party Notices and Provenance

This repository is licensed under the MIT License (see `LICENSE`). At the
current stage **no third-party source code is vendored**; this file records the
policy and the planned dependencies so every addition can be reviewed before
distribution.

## Planned / referenced components

| Component | License / terms | Status in this repo | Notes |
|---|---|---|---|
| Dynarmic (upstream `lioncash/dynarmic`, archived 2024-03-12; community forks) | 0BSD | referenced in design; not vendored yet | Pin fork + commit and keep copyright notice when integrated; see `third_party/README.md` |
| ANGLE | BSD-style | planned for graphics | Verify per-file notices when integrated |
| AOSP / bionic / linker64 / libcore / framework | Apache-2.0 / BSD per file | planned; image referenced by manifest/checksum | Do not commit full AOSP image; verify notices per file |
| OpenJDK (if used) | GPLv2 + Classpath Exception | not included | Review distribution obligations before shipping |
| Tinydroid | PolyForm Noncommercial 1.0.0 | **reference/study only** | Do not copy code into this MIT project without an appropriate license from the author |
| Free Fire, XAPK, `libanogs.so`, `libanort.so`, `libGGP.so`, GMS/Play Store | proprietary / Terms of Service | **not included or redistributed** | Users must supply their own legally obtained APK/XAPK; technical compatibility is not authorization to distribute or to bypass checks |

## Policy

1. Any new dependency must have a license compatible with MIT distribution (or
   be clearly isolated as an optional user-supplied component).
2. Add the dependency, version/commit, URL, license and required notice here
   before merging.
3. Record patches applied to third-party code and keep them minimal.
4. Never commit proprietary binaries, APKs/XAPKs, GMS, account data or game
   anti-cheat libraries.
5. Technical compatibility work (e.g. porting native libraries) does not replace
   a license/ToS review before distributing or offering the runtime as a product.
