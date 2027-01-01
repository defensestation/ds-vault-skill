<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <img src="assets/logo.svg" alt="DS Vault logo" width="120" height="120">
</picture>

# DS Vault skill

**One vault for every secret. Build your own app for it.**

[DS Vault](https://github.com/defensestation/ds-vault) · [The rules](https://github.com/defensestation/ds-vault-contracts) · [Features](ds-vault/references/coverage.md) · [Install](#install-it)

</div>

One AI skill that helps an agent build, test or review software for DS Vault: clients, teams, sharing, services, AI agents over MCP, servers, browser extensions and storage backends.

## Why a skill?

An AI agent writes code quickly, but it shouldn't invent security. This skill gives it exact rules, clear limits and fourteen testers. You choose what to build, in which language, and where it runs.

## Install it

This installs the skill for both Codex and Claude Code. The download is about 24 MB, nearly all of it encrypted test data.

With Node 22.20 or newer, use the [skills](https://github.com/vercel-labs/skills) installer:

```sh
npx skills add defensestation/ds-vault-skill -g -a codex -a claude-code
```

Or use ours, which also checks the bundled test files. You need Git and Node 20 or newer.

```sh
git clone https://github.com/defensestation/ds-vault-skill.git
cd ds-vault-skill
node install-local.mjs
```

## Try it

Open a new session in an empty folder and paste this. In Claude Code, start with `/ds-vault` instead of `$ds-vault`.

```text
$ds-vault Build me a personal password manager that runs locally. Let me generate passwords, save and search logins, and lock my vault. Run the app and show me how to try it.
```

The skill builds and tests with made-up data.

## More about installing

To update a copy you installed with `npx skills`, run `npx skills update ds-vault -g`. To install for one project only, run the install command from that project without `-g`.

For an official release, [verify the publisher signature and matching contracts and skill](https://github.com/defensestation/ds-vault-contracts/blob/main/RELEASES.md) with an independently trusted key and verifier before running the installer or loading the skill. Supply any reviewer signature required by local policy. Stop on verification failure. Our installer checks file consistency only.

Our installer copies the complete offline bundle to each personal skills directory. It leaves an identical installation alone. If an old copy exists, review it first and run `node install-local.mjs --update` to save it outside the discovery directory and install a fresh copy. The installer prints the backup path. It refuses to replace a symlink.

| Tool | Personal installation | Example prompt |
|---|---|---|
| [Codex](https://developers.openai.com/codex/skills/) | `~/.agents/skills/ds-vault` | `$ds-vault test the folder backend with synthetic data` |
| [Claude Code](https://code.claude.com/docs/en/skills) | `~/.claude/skills/ds-vault` or the configured Claude directory | `/ds-vault review my client without modifying it` |

To install for one project by hand, copy the entire [ds-vault folder](ds-vault/SKILL.md) into an empty `.agents/skills/ds-vault` or `.claude/skills/ds-vault` in that project. Avoid duplicate names across scopes. A personal Claude Code skill takes precedence over a project skill with the same name. Start a fresh session from the project and check the skill picker.

## Test a program without an agent

You need Node 20 and, for most testers, OpenSSL 3.5, each or newer. This tests the example folder backend:

```sh
cd ds-vault
VAULT_FOLDER="$(mktemp -d)" node scripts/test-backend.mjs --role both -- python3 examples/folder_backend.py
```

There are fourteen testers for any programming language, and a made-up website for trying a browser extension. The [list of features](ds-vault/references/coverage.md) shows the rule and the test for each one.

With two or three client builds, use the [interoperability guide](ds-vault/conformance/interop.md) to check shared history, edits and recovery. The driver runs locally.

**Passing doesn't mean secure.** It shows that a program follows the tested parts of the format. Before real secrets go in, a person who knows security must review the program.

## Local example checks

Run `node --test tests/*.test.mjs` to check installation in disposable directories and the service examples. From this repository run `python3 -B tests/test_server.py` for the HTTP handlers with temporary SQLite databases. Run `node tests/mcp-pipes.mjs` to exercise the MCP example with the test host over process pipes. These are supplementary checks. The published server and MCP drivers still use real listeners.

## The offline bundle

The [contracts repository](https://github.com/defensestation/ds-vault-contracts/tree/main/conformance) owns the rules, fixtures, verifier and test drivers. The skill includes copies in `ds-vault/format`, `ds-vault/conformance` and `ds-vault/scripts`. Edit the originals. After reviewing the source changes, refresh and verify the package from this directory.

```sh
node ../ds-vault-contracts/conformance/bundle.mjs
node check-copy.mjs ../ds-vault-contracts --write
node check-copy.mjs ../ds-vault-contracts
```

The last command is read-only. It compares nested files and directories, including the licences. Extra files are reported and left in place.

## Licence

**Free for people. Free inside your company. Talk to us if you sell it.**

- **Personal and other noncommercial use** is free under the [PolyForm Noncommercial License](LICENSE.md).
- **Use inside your own company** is free under the [PolyForm Internal Use License](LICENSE-INTERNAL-USE.md).
- **Selling it, or hosting it for customers,** needs [written permission](COMMERCIAL.md). We intend to allow most requests.
- **Contributors** can [earn commercial permission](CONTRIBUTING.md#what-you-can-earn) through their work.

Report security problems [privately](SECURITY.md).
