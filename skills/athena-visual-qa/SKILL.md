---
name: athena-visual-qa
description: Run closed-loop visual verification using agent-browser across 4 viewports x light/dark, athena-visual-diff OKLab HyAB+AA and DSU bounding boxes, shifts.cjs CLS checks, milestone chrome-devtools-mcp inspection, and an isolated Adversarial Visual Critic capped at 3 iterations. Use when verifying rendered UI layouts, regressions, or layout stability.
---

# Athena Visual QA

Execute a bounded (`<= 3` iterations), evidence-driven visual regression and layout-stability loop.

## Workflow

1. **Capture Matrix via `agent-browser` (4 Viewports × Light/Dark):**
   - Capture every target route in both `light` (`#F9F9F9`) and `dark` (`#0A0A0A`) themes across 4 viewports (`375x812@2x`, `768x1024@2x`, `1280x800@2x`, `1440x900@2x`).
   - Prefer compact `@eN` accessibility-tree snapshots/refs for inspection instead of dumping full `outerHTML`.
2. **Perceptual Diff via `athena-visual-diff`:**
   - Run `VisualDiff::compare_rgba` (`rayon` OKLab HyAB + `pixelmatch`-parity 3×3 `is_antialiased` detector + 8×8 windowed SSIM + DSU connected-component bounding boxes).
   - Pass compact DSU bounding boxes `(x, y, width, height, changed_pixels)` sorted by area descending and diff PNGs rather than raw pixel arrays.
3. **Layout Shift Verification via `shifts.cjs`:**
   - Run `shifts.cjs` under throttled `slow4g` with cache disabled across mobile and desktop widths (`before` -> fix cause -> `after` -> `compare`) plus post-interaction flows.
   - Fix root causes (explicit dimensions, reserved space, matched font metrics, tabular-nums), never fade/delay masks.
4. **Milestone Deep Trace via `chrome-devtools-mcp`:**
   - Invoke `chrome-devtools-mcp` ONLY at milestone sign-off or when diagnosing stubborn DOM/paint/network waterfalls—never on every loop step.
5. **Isolated Adversarial Visual Critic (`<= 3` Iterations):**
   - Send screenshots, SSIM/mismatch metrics, DSU BBoxes, and `DESIGN.md` to an isolated critic subagent with no shared author justification.
   - Stop after **at most 3 fix-verify iterations**; if blocking defects remain on iteration 3, escalate with captured evidence.
   - Clean up all browser/daemon sessions on exit (`0` orphan processes).

## Reference

- Viewport matrix & pass thresholds: [references/viewport-matrix.md](references/viewport-matrix.md)

## Out of Scope

- Design token/palette authoring: use `athena-design-system`.
- Motion timing curves and `prefers-reduced-motion`: use `athena-motion-polish`.
- WCAG/APCA contrast, `axe-core`, and SARIF triage: use `athena-a11y-audit`.
