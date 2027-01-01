# Security Policy

## Supported versions

Only the latest commit on `main` (and the most recent released tag, when it
exists) receives security fixes. The project is pre-1.0 and evolving rapidly.

## Reporting a vulnerability

**Do not open a public issue for security problems.**

Use GitHub's private vulnerability reporting on this repository
(`Security` → `Report a vulnerability`) or contact the maintainer
[`@josuesilva05`](https://github.com/josuesilva05) privately.

Please include:

- affected crate/component and commit;
- steps to reproduce or a minimal test case;
- expected vs. actual behavior;
- impact assessment (e.g. guest→host escape, VFS sandbox escape, memory
  corruption, denial of service).

We aim to acknowledge reports within 72 hours and will coordinate disclosure
after a fix is available.

## Scope

The runtime executes **untrusted ARM64 guest code**, so the following are in
scope:

- guest memory validation / fastmem / VEH faults escaping the guest address
  space or corrupting host memory;
- JIT cache poisoning or self-modifying code invalidation flaws;
- syscall argument validation, fd/VFS sandbox escapes, path traversal;
- scheduler/dispatcher races, deadlocks, or state corruption;
- JNI/Java handle lifetime bugs once those layers exist;
- supply-chain issues in pinned native dependencies.

## Out of scope

- Requests to bypass, defeat, or evade anti-cheat, bans, Play Integrity, or
  licensing checks are **not** security reports and will not be supported.
  HyperBridge aims for technical fidelity of the runtime, not evasion.
- Running proprietary games/apps without authorization from their rightsholders.
- Vulnerabilities in the guest application itself (report upstream).
