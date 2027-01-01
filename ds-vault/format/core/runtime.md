# Protecting secrets during use

These requirements apply to every production client that handles secrets, including a host, helper or service caller. Apply them to the shipped build on each supported platform. They add no vault fields, protocol messages or user settings. A test adapter using only public fixtures cannot establish production compliance.

## Required controls

1. **Isolation.** If any component holds or opens the root, confine it to an OS-enforced boundary or separate device. Keep network access, untrusted callers and extensions outside the key holder. Expose only checked operations through a narrow interface. Enforce permissions inside the boundary. A module in a shared address space is insufficient. Preserve the [host separation rules](../protocols/services.md#what-each-side-trusts).
2. **Lifetime.** Give every secret an owner and a bounded use. Limit root and session keys to the unlocked session. Decrypt working values only for the operation, minimize copies, clear mutable buffers and release handles on success, failure and cancellation. On lock or close invalidate the session, clear active loans, keys and cached entries, cancel queued work and reject late results even after reopening. Prevent an old completion from affecting new work. Never reuse a live or retired operation identity across sessions. Keep secrets out of logs, traces, reports and errors. Follow the [encrypted cache rules](../features/secrets.md#protecting-cached-values). Recipients own any copies already delivered.
3. **Cryptographic operations.** Use maintained libraries. Require constant-time implementations for secret-dependent operations where applicable, including authentication tag checks. Do not add secret-dependent shortcuts. Identify the library, version, target and implementation selected in the release build. Document the timing guarantees and limits for each primitive. Do not assume the whole protocol runs in constant time.
4. **Memory.** Where supported, use protected allocations and lock sensitive pages against paging. Keep buffers protected through clearing. Minimize runtime-managed copies even when the platform cannot lock them.
5. **Diagnostics.** Where supported, exclude sensitive pages or the process from crash dumps and diagnostic snapshots. Always suppress secret content in application diagnostics.
6. **Hardware.** Automatically use hardware-enforced key protection where the platform supports the relevant operation, including protection of the device secret. Record which keys remain non-exportable and which enter ordinary memory. Follow [device unlock](unlock.md) for verification, enrollment and the limited software exception. A hardware check at unlock does not protect subsequent plaintext.

Apply each available protection even when others are unavailable. A missing permission, configuration error, failed probe, cancelled prompt or broken API is not evidence of missing support. If a required protection cannot be established or is lost, stop the affected operation and clear affected secrets. Never silently downgrade an enrolled device.

## Evidence for each build

Use synthetic secrets. An assessor must determine the target independently of the client report. For a combined build include every role, set `holdsRoot` if any role handles the root, and test each applicable path. Check the following on the actual target.

| Finding | Evidence to retain |
|---|---|
| `isolation` | Identify key holders. Verify the OS or device policy denies network access to the holder and denies direct key access to callers. Exercise unauthorized requests. For a caller alone, verify no root path exists. |
| `lifetime` | Inspect buffer ownership and copies. Exercise success, exceptions, cancellation, expiry, overlapping requests, lock during work, reopening and late completion. Check diagnostics for test markers. |
| `constantTime` | Review the selected library paths and their guarantees. Test the shipped build on target hardware for timing regressions. Record scope and limitations. |
| `memory` | Confirm actual page protections, cleanup and refusal on protection failure. |
| `dumps` | Check effective exclusions and a controlled diagnostic capture for test markers. |
| `hardware` | Check key provenance, enforced operations and refusal on failed or cancelled verification. Test offline unlock and applicable enrollment restrictions. |

Document genuine absence with platform evidence and remaining exposure. A passing test cannot exclude all copies, timing leaks or misuse by a compromised device.

### Checking the report

Run from the conformance directory in contracts or from the installed skill directory.

```sh
node scripts/check-runtime.mjs target.json report.json path/to/shipped-build
```

The assessor supplies the exact build file and a target JSON object like this one. Name the OS, version and hardware profile. Each capability flag means that the platform supports the corresponding protection for an applicable path. Use false only for documented absence or inapplicability.

```json
{"platform":"Test OS 1 on device A","holdsRoot":true,"memory":true,"dumps":true,"hardware":false}
```

The report is a JSON object with `targetSha256` and `buildSha256` (lowercase SHA-256 hex of the exact files) and one field per finding above. Each finding has exactly two fields, for example `{"status":"pass","evidence":"run-42.memory"}`. Use a non-secret evidence ID of 1–128 ASCII letters, digits, dots, underscores or hyphens starting with a letter or digit. Keep the underlying records for review.

- `lifetime` and `constantTime` always require `pass`.
- `isolation` requires `pass` for a root holder and `outside` otherwise.
- `memory`, `dumps` and `hardware` each require `pass` when supported and `unavailable` otherwise. Include evidence for every exception.

The checker rejects mismatched files, incomplete findings and unexpected statuses. It does not authenticate the inputs, inspect the evidence or test the device. Verify the provenance of the build and target, then review the referenced evidence before claiming compliance.
