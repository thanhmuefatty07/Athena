---
name: athena-design-system
description: Synthesize architectural design tokens and DESIGN.md specs using athena-design-kb BM25 lookup, W3C DTCG tokens.json, and Tailwind v4 @theme with light #F9F9F9 and dark #0A0A0A discipline. Use when creating or refactoring UI themes, palettes, typography scales, or design systems.
---

# Athena Design System

Generate deterministic, anti-slop design foundations from `athena-design-kb` before authoring components.

## Workflow

1. **Query `athena-design-kb` (`BM25`):**
   - Load `DesignKb::global()` and call `DesignKb::search(query, top_k)` across MIT CSV datasets (`styles`, `colors`, `typography`, `charts`, `ux-guidelines`, `landing`, `stacks`).
   - Select one cohesive style, palette, and font pairing matching the product domain rather than blending generic defaults.
2. **Enforce Architectural Light & Dark Surface Discipline:**
   - **Light primary surface:** `#F9F9F9` with crisp dark ink (`#111111`–`#18181B`) and `1px` hairline borders (`#E4E4E7`).
   - **Dark primary surface:** `#0A0A0A` with elevated neutral layers (`#111111`, `#171717`), high-contrast ink (`#FAFAFA`), and subtle neutral borders (`#262626`).
   - Reserve accent color strictly for primary actions, active focus, and semantic status; never wash cards in `#6366f1`/`#a855f7` gradients or neon glows.
3. **Emit W3C DTCG `tokens.json`:**
   - Export canonical W3C Design Tokens Community Group JSON using `$value`, `$type`, and `$description` across `color`, `typography`, `spacing` (`4px`/`8px` rhythm), `radius`, and `shadow`.
4. **Emit Tailwind v4 `@theme` CSS:**
   - Map DTCG tokens into `@theme { --color-...; --font-...; --radius-...; }` alongside explicit light (`#F9F9F9`) and dark (`#0A0A0A`) semantic CSS custom properties.
5. **Write `DESIGN.md`:**
   - Document the modular type scale, light/dark token table, 4px/8px spacing rhythm, interactive state matrix (`default`, `hover`, `focus-visible`, `disabled`), and domain anti-slop guardrails.

## Reference

- Minimal DTCG + Tailwind v4 `@theme` skeleton: [references/dtcg-tailwind-template.md](references/dtcg-tailwind-template.md)

## Out of Scope

- Screenshot diffing, CLS runs, and visual critic loops: use `athena-visual-qa`.
- Animation springs and reduced-motion rules: use `athena-motion-polish`.
- WCAG/APCA contrast verification and SARIF triage: use `athena-a11y-audit`.
