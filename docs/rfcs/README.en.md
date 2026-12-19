# RFC Summary Index (0001–0012)

[日本語](README.md) · English

This page summarizes the 12 core Liminwall security and architecture RFCs so English-speaking maintainers, contributors, and security reviewers can quickly locate invariants and navigate the Japanese specification documents.

| RFC | Title | Security & Architecture Summary | Specification (Japanese) |
|---|---|---|---|
| **RFC 0001** | Defense-First | Establishes incident investigation, log rule verification, and containment as the primary defaults rather than unguarded offensive automation. | [0001-defense-first.md](0001-defense-first.md) |
| **RFC 0002** | Abuse Resistance | Enforces target ownership verification, required task allow-rules (`intercept_rules`), and unconditional blocking of Tor / `.onion` egress. | [0002-abuse-resistance.md](0002-abuse-resistance.md) |
| **RFC 0003** | Defense-Only Build | Ensures standard builds exclude attack simulation routes at compile time (`404 Not Found`) without runtime env-var overrides. | [0003-defense-only-build.md](0003-defense-only-build.md) |
| **RFC 0004** | Command Runner | Isolates agent commands inside read-only container runners or constrained task environments routed solely through the recording proxy. | [0004-command-runner.md](0004-command-runner.md) |
| **RFC 0005** | Task Quarantine | Stops runaway or policy-violating tasks via immediate quarantine on forbidden calls and staged cooling/quarantine on repeated denials. | [0005-task-quarantine.md](0005-task-quarantine.md) |
| **RFC 0006** | Secrets at Rest | Protects LLM API keys, proxies, MCP headers, and settings via authenticated encryption (`secretbox`), DTO masking, and master-key rotation. | [0006-secrets-at-rest.md](0006-secrets-at-rest.md) |
| **RFC 0007** | Password Hashing | Hashes operator passwords with Argon2id and separates session JWT HMAC-SHA512 signing keys via HKDF-SHA3-512. | [0007-password-hashing.md](0007-password-hashing.md) |
| **RFC 0008** | Post-Quantum Cryptography | Secures PQ archives with RFC 9180 hybrid HPKE (`MLKEM1024-P384` / `MLKEM768-X25519`) and dual Ed25519 + NIST FIPS 204 ML-DSA-87 signatures. | [0008-post-quantum.md](0008-post-quantum.md) |
| **RFC 0009** | Liminwall ICE | Implements 5-tier active containment (`WHITE` → `BLUE` → `RED` → `BLACK` → `ABSOLUTE`), Liminal deception decoys/canaries, and SHA-256 event hash chains. | [0009-liminwall-ice.md](0009-liminwall-ice.md) |
| **RFC 0010** | Supply Chain | Pins GitHub Actions by 40-char commit SHA, disables release build caches, generates Go/Web SBOMs, and verifies signed tags. | [0010-supply-chain.md](0010-supply-chain.md) |
| **RFC 0011** | Containment Ops Game Mode | Adds an isolated, deterministic turn-based containment training simulator with zero runtime access to production ICE, DB, or process state. | [0011-game-mode.md](0011-game-mode.md) |
| **RFC 0012** | Windows Endpoint Sensor (stage-1 converter implemented) | Specifies observation-only coverage of the Windows host: canary files audited through the built-in Security log (event 4663), exported by the operator and minimized by an unprivileged converter into the existing file-upload path. No blocking, no new HTTP entry, no cloud upload. | [0012-windows-endpoint-sensor.md](0012-windows-endpoint-sensor.md) |
