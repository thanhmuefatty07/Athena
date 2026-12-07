# Athena Agent Skills Pack

Declarative, zero-hook progressive-disclosure skills compatible with Antigravity, Claude Code, and Codex.

## Skills

| Skill | Responsibility | Entrypoint |
|---|---|---|
| `athena-design-system` | `athena-design-kb` BM25 lookup, DTCG `tokens.json`, Tailwind v4 `@theme`, `DESIGN.md` | [SKILL.md](athena-design-system/SKILL.md) |
| `athena-visual-qa` | `agent-browser` capture, `athena-visual-diff`, `shifts.cjs` CLS, milestone DevTools, critic loop | [SKILL.md](athena-visual-qa/SKILL.md) |
| `athena-motion-polish` | `motion` v15 curves, compositor-only properties, `prefers-reduced-motion` | [SKILL.md](athena-motion-polish/SKILL.md) |
| `athena-a11y-audit` | WCAG 2.1 AA, APCA Lc, `axe-core`, 375px overflow, `athena-design-audit` SARIF triage | [SKILL.md](athena-a11y-audit/SKILL.md) |
| `athena-research-extract` | `athenad` `/v2/*`, Dual MCP `2026-07-28`, UTCP, WASI-P2 TOON, SSRF/RFC 9309 | [SKILL.md](athena-research-extract/SKILL.md) |
| `athena-security-gate` | Rust safety, `cargo deny`/`audit`, Phase-A freeze, license wall, A2UI allowlist, digests | [SKILL.md](athena-security-gate/SKILL.md) |

## Verification

- Discovery index: `.well-known/agent-skills/index.json`
- Integrity manifest: `shasum -a 256 -c skills/digests.sha256`
- Security invariant: 0 executable hooks, 0 shell hook YAML frontmatter, pure Markdown + JSON + SHA-256.
