---
name: athena-a11y-audit
description: Audit accessibility and anti-slop HTML/CSS compliance using WCAG 2.1 AA, APCA Lc perceptual contrast, axe-core, 375px horizontal overflow checks, keyboard focus-visible/touch targets, and athena-design-audit SARIF 2.1.0 triage. Use when validating accessibility or triaging design-audit SARIF results.
---

# Athena Accessibility & Anti-Slop Audit

Enforce verifiable accessibility and structural HTML/CSS quality gates before visual sign-off or merge.

## Quantitative Pass Gates

1. **Contrast (WCAG 2.1 AA + APCA Lc):**
   - Body text: WCAG `>= 4.5:1` AND APCA `|Lc| >= 60`.
   - Large text (`>= 18pt` / `>= 14pt` bold) & UI borders/icons: WCAG `>= 3.0:1` AND APCA `|Lc| >= 45`.
   - Check both `#F9F9F9` light mode and `#0A0A0A` dark mode surfaces.
2. **`axe-core` Violations:**
   - **`0` critical** and **`0` serious** violations across rendered light/dark views.
3. **375px Horizontal Overflow:**
   - **`0` horizontal overflow** at `375x812`: `document.documentElement.scrollWidth <= window.innerWidth` (catch fixed-width wrappers, unclipped code/tables, negative margins).
4. **Keyboard & Touch Ergonomics:**
   - Every interactive control must be a semantic `<button>`, `<a href>`, `<input>`, or proper ARIA widget with keyboard activation (`Enter`/`Space`). Never leave clickable `<div>`/`<span>` elements without role, `tabIndex`, and key handlers.
   - Visible `:focus-visible` indicator on every focusable control; **never** suppress focus with `outline: none` without a higher-contrast replacement ring.
   - Touch targets: `>= 44x44px` recommended (`>= 24x24px` minimum per WCAG 2.2 AA).
5. **`athena-design-audit` SARIF 2.1.0 Triage:**
   - Run `athena-design-audit` (depth-bounded `SlabDom` analyzer) on built HTML/CSS and triage the emitted SARIF v2.1.0 report in strict severity order: `error` -> `warning` -> `note`.

## Reference

- SARIF triage matrix & 375px overflow check snippet: [references/sarif-triage.md](references/sarif-triage.md)

## Out of Scope

- Screenshot diffs and CLS videos: use `athena-visual-qa`.
- Token generation: use `athena-design-system`.
- Motion rules: use `athena-motion-polish`.
