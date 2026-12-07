---
name: athena-motion-polish
description: Enforce crisp UI motion rules using motion v15 springs and easing, GPU-composited transform and opacity only, mandatory prefers-reduced-motion support, zero transition all, and zero decorative bounce. Use when implementing or reviewing UI animations and transitions.
---

# Athena Motion Polish

Keep interface motion fast, deterministic, compositor-only, and strictly purposeful.

## Hard Rules

1. **Compositor-Only Properties (`transform` and `opacity`):**
   - Animate ONLY GPU-composited properties (`transform`, `opacity`, and static-bounds `clip-path`).
   - **NEVER** animate layout or paint properties (`width`, `height`, `top`, `left`, `right`, `bottom`, `margin`, `padding`, `border-width`, `box-shadow` spread loops).
2. **`zero transition: all`:**
   - **NEVER** write `transition: all` or Tailwind `transition-all`.
   - Always enumerate explicit properties (`transition-property: transform, opacity` or `transition-[transform,opacity]`).
3. **`motion` v15 Timing & Springs:**
   - Use `motion` v15 (`motion/react` / `motion`) with crisp architectural curves:
     - Micro-feedback (buttons, toggles, menus): `120ms–200ms`, `cubic-bezier(0.22, 1, 0.36, 1)`.
     - Panels/drawers/modals: `180ms–260ms`, critically damped spring (`stiffness: 420, damping: 36, mass: 1` or `bounce: 0`).
   - Keep `will-change: transform, opacity` scoped only to actively animating layers.
4. **Zero Decorative Bounce or Idle Motion:**
   - **NEVER** use rubbery overshoot springs (`bounce > 0.1`), infinite floating badges, pulsing glows, or scroll-jacked hero gimmicks.
   - Motion must clarify spatial origin or state change—never decorate static cards.
5. **Mandatory Reduced Motion:**
   - Wrap CSS keyframes/transitions in `@media (prefers-reduced-motion: reduce)` and configure `<MotionConfig reducedMotion="user">` in `motion` v15.
   - Under reduced motion, collapse spatial travel (`translate*`/`scale*`) to `0` and preserve instant state visibility or a minimal `<= 100ms` opacity crossfade.

## Out of Scope

- Recording CLS and before/after browser diffs: use `athena-visual-qa`.
- Palette/token synthesis: use `athena-design-system`.
- Accessibility contrast and SARIF static checks: use `athena-a11y-audit`.
