# Releases and vault migrations

A **format version** identifies the rules for vault bytes and transitions. A **release** identifies one fixed set of rules, test data, conformance tools, Lean sources and AI skill. Multiple releases can describe the same format. An **app version** identifies one builder's implementation.

## Published releases

- Once published, a release identifier must always refer to the same contents. Corrections, including changes to a proof, fixture or skill, get a new release identifier. Publish warnings about an old release separately. A development branch can change.
- Builders must be able to select a specific release and check its contents offline. Keep the chosen identifier and content digest with the build and test results. A branch name or a moving “latest” label alone cannot identify a release.
- A release using the same format version must preserve the interpretation of valid vaults and the ability of conforming clients to work together within their supported capabilities. Incompatible changes require a distinct format version. Updating a client, skill, test or storage service does not authorize rewriting an existing vault.

## Publisher signatures

Every official DS Vault release must carry a valid signature from Defense Station over its release identifier and the exact lock covering the format, conformance tools, Lean sources and installable skill. A local snapshot, unsigned draft or third-party build cannot claim that status. Independent builders can publish under their own identity and users can choose their own trusted publishers.

Before accepting an official release, verify the selected identifier, the four trees and the publisher signature offline with a previously trusted publisher key and verifier. Never take the trust decision from the candidate itself. Reject missing or invalid signatures, substituted contents and conflicts with a saved pin. Never fall back to accepting a draft when verification fails.

Builders can additionally require an independent reviewer. When required, verify a separate reviewer signature for the same identifier and lock against a locally selected, distinct key. Never allow a reviewer to substitute for the publisher. The builder controls this requirement even if the release omits the reviewer signature. Recheck the live policy before activation.

A verified release carries no authority to install an update, replace a trusted key, access a vault or consent to migration. An older signed release can still have a valid signature. Keep the chosen pin and check any local update restrictions separately.

## Incompatible migrations

**Version 1 defines no incompatible migration operation.** A v1 client must stop on an unsupported version and preserve its last verified state. It must never reinterpret an unknown version as v1, overwrite a newer register with an older tip, or drop data to make a conversion succeed.

A future migration protocol must meet all of these requirements before a client can commit an incompatible change.

1. Verify the current vault, authority and accepted history. Stage and verify the complete target separately, including the data and recovery paths the protocol requires. Stop if anything required cannot be preserved or verified.
2. Show the owner which vault will change, its current and target formats, the target release, and the effect on older devices and recovery. Require an explicit decision for this migration. Unlocking, installing an app, a release signature or a backend instruction cannot supply it.
3. Bind authenticated owner consent to this vault, verified source tip, target format, exact staged target and target release digest. Enforce all existing approval requirements as well. For a shared vault, apply its owner and approval rules. A writer alone gains no new authority.
4. Recheck against the live source before switching. If the source, target or authorization changes, stop and re-evaluate. A changed plan needs fresh consent. A refusal or failed check must leave the live source unchanged. Resolve an uncertain commit using verified history before retrying.

These are requirements for a future protocol. They add no new v1 record, action, signing format or trust in storage.

[Core](README.md) · [Compatibility](../README.md#14-compatibility)
