# Security Policy

## Supported Versions

| Version | Status | Notes |
| :--- | :--- | :--- |
| `0.5.3` | **Current** | Supported-version table correction and documentation convergence; library code unchanged from `0.5.0` |
| `0.5.2` | Previous | Documentation convergence and audit-readiness pack |
| `0.5.1` | Previous | Security policy, audit-readiness and deployment-hardening documentation |
| `0.5.0` | Previous | Parallel bit-sliced SM4, Tongsuo ECDHE mTLS interop, red-team hardening |
| `0.4.1` | Previous | RC3 migration baseline |
| `<= 0.4.0` | Unsupported | Upgrade to the latest release |

Include the exact package version and target (`wasm`, `js`, or `native`) in any report.

## Reporting a Vulnerability

Please **do not open a public GitHub issue** for a suspected vulnerability.

Use GitHub's private vulnerability reporting on this repository:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability** (GitHub Security Advisories).
3. Include affected version/target, a minimal reproducer or test vector, impact, and any suggested fix.

If private reporting is unavailable, contact the maintainer privately through the GitHub profile linked from this repository before disclosing details publicly. This is a best-effort open-source project without a paid bug bounty; reports are acknowledged and triaged as quickly as practical.

## Security Model and Scope

In scope:

- `crypto/{ct,sm2,sm3,sm4}`: constant-time primitives, GM/T SM2/SM3/SM4 implementations, and encodings.
- `sm9`: SM9 signing, encryption, key exchange, and KDF/MAC helpers.
- `record`, `handshake`, `state`, `x509`: TLCP 1.1 record/handshake state machines, session resumption, certificate validation, and strict DER/ASN.1 parsing.
- Public API contracts that could leak secrets, accept malformed wire data, or violate the documented constant-time boundary.

Out of scope (host/environment responsibilities):

- The host OS, JavaScript JIT, WebAssembly VM, garbage collector, CPU microarchitecture, and physical side channels.
- CSPRNG seed/entropy quality, private-key storage, HSM/SDF/PKCS#11 integration, OS clock/OCSP/CRL policy, and socket/async runtime bindings.
- Denial of service caused by a host supplying an empty or broken entropy source (empty seeds fail closed).

## Security Documentation

- [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md) — internal red-team findings, fixes, and threat model.
- [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md) — per-access constant-time audit ledger and benchmarks.
- [`docs/DEPLOYMENT_HARDENING.md`](docs/DEPLOYMENT_HARDENING.md) — runtime, HSM, CSPRNG, and deployment controls.
- [`docs/AUDIT_READINESS.md`](docs/AUDIT_READINESS.md) — reproducible evidence pack for an independent reviewer.
- [`docs/VERIFICATION_LOG.md`](docs/VERIFICATION_LOG.md) — three-target test, interop, and benchmark records.

## Disclosure Policy

We aim to confirm the report, prepare and test a fix, publish a patched release with an advisory when appropriate, and credit the reporter unless anonymity is requested. Please do not publish exploit details before a fix or an agreed disclosure date.
