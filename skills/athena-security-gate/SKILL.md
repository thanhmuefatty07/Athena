---
name: athena-security-gate
description: Execute Athena pre-merge security and compliance gates including unsafe_code forbid, cargo deny, cargo audit, Phase-A freeze verification, AGPL-3.0/Commons-Clause/tldraw/Aceternity license wall, A2UI component allowlist, SHA-256 skill verification, and zero orphan processes. Use before merging or releasing changes.
---

# Athena Security Gate

Verify all hard security, supply-chain, license, UI-surface, skill-integrity, and process invariants prior to merge.

## Mandatory Checklist

1. **Rust Safety & Workspace Lints (`rustc 1.100.1`, Edition 2024, resolver 3):**
   - Confirm `crates/Cargo.toml` enforces `unsafe_code = "forbid"` and zero `unsafe` exists in `crates/` outside `crates/athena-lexbor-ffi/`.
   - Confirm `.cargo/config.toml` sets `min-publish-age = "7 days"`.
   - Run and pass:
     - `cargo fmt --manifest-path crates/Cargo.toml --all -- --check`
     - `cargo clippy --manifest-path crates/Cargo.toml --locked --workspace --all-targets -- -D warnings`
     - `cargo nextest run --manifest-path crates/Cargo.toml --locked --all-targets`
2. **Supply-Chain & License Wall:**
   - Run `cargo deny --manifest-path crates/Cargo.toml --locked check` (`advisories`, `bans`, `licenses`, `sources` all `ok`).
   - Run `cargo audit --no-fetch --file crates/Cargo.lock --ignore RUSTSEC-2024-0436` (`0` vulnerabilities).
   - Confirm **zero** `AGPL-3.0`, `Commons-Clause`, `tldraw`, `Aceternity`, `react-bits`, `fastembed`, or `native-tls` dependencies in `crates/` or lockfiles.
3. **Phase-A Freeze Verification:**
   - Confirm `git diff --exit-code 61a9cad911a05cdaf593db87ddbfdf2161d37481..HEAD -- src/ results/core-research-cloud-024/ Cargo.toml Cargo.lock` exits `0` with empty diff.
4. **A2UI Component Allowlist (`/v2/a2ui/surface`):**
   - Enforce A2UI v0.8 20-component allowlist (`AudioPlayer`, `Badge`, `Button`, `Card`, `CheckBox`, `Code`, `Column`, `DateTimeInput`, `Divider`, `Icon`, `Image`, `List`, `Modal`, `MultipleChoice`, `Row`, `Slider`, `Tabs`, `Text`, `TextField`, `Video`).
   - Reject prototype-pollution keys (`__proto__`, `constructor`, `dangerouslySetInnerHTML`, `srcdoc`) and injection patterns (`<script`, `<iframe`, `javascript:`, `onerror=`).
5. **Skill Integrity & Zero-Hook Audit:**
   - Confirm **0 executable hooks** (`hooks/`, `postinstall`, `.sh`, `.ps1`, `.py`, `.cjs`, `.js`, or shell hook YAML frontmatter) in `skills/`.
   - Run `shasum -a 256 -c skills/digests.sha256` -> `100% OK`, and verify `.well-known/agent-skills/index.json` SHA-256 digests match.
6. **Zero Orphan Processes:**
   - Confirm `0` lingering `athenad`, headless Chromium, `agent-browser`, or `chrome-devtools-mcp` processes remain after tests/QA.

## Out of Scope

- Live browser capture & visual diffs: use `athena-visual-qa`.
- Web extraction & MCP/UTCP usage: use `athena-research-extract`.
