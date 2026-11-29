# Compatibility Testing — SecureVault v0.7.0

## Format policy

- Format v2 is legacy and remains readable.
- Format v3 is the current write format.
- Application version and container format version are independent.
- Key Slot changes always produce a new output container; the source is not overwritten.
- v2 password change migrates to v3. v2 Add Password Slot migration preserves the old password in slot 1 and adds the new password in the requested slot. v2 slot removal is not applicable because v2 has no slots.

## Required final-suite cases

1. A known v0.2.1/v0.4.x v2 fixture must verify and decrypt under v0.7.0.
2. New v3 AES-GCM files must round-trip and reject wrong passwords, tampering, truncation and trailing bytes.
3. Cascade4 is currently disabled because its configured Serpent key size does not match the pinned implementation API. Do not create fixtures or claim interoperability until an approved suite revision and independent review establish the exact construction.
4. v3 Key Slot add/remove/change operations must keep or revoke only the intended passwords and preserve encrypted payload data.
5. v2-to-v3 password migration must preserve the plaintext and original v2 bytes.
6. Archive create/list/verify/extract must preserve valid directory trees and reject malicious paths and structural collisions.
7. Vault random-access reads must authenticate requested records and terminal framing; write/truncate operations must reject tampered source blobs.
8. Vault manifest replacement and orphan optimization must be exercised with injected termination points before/after commit publication.
9. Cross-platform test fixtures must be produced and consumed on Windows and Ubuntu; macOS remains blocked until supported and tested.

## Test execution rule

Do not run ad hoc tests during feature implementation. The final canonical runner is `scripts/test_all.ps1`. It records each command result and produces one consolidated JSON report at `test_validation/SecureVault_test_results.json`. Native filesystem mounting checks remain `BLOCKED` until the corresponding adapters are implemented; the runner must not report them as passed.
