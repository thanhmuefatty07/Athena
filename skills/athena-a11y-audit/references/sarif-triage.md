# `athena-design-audit` SARIF 2.1.0 Triage & 375px Overflow Check

## SARIF Triage Order

| SARIF `level` | Rule Categories | Merge Gate |
|---|---|---|
| `error` | Clickable `<div>` without role/focus, `outline: none` suppression, WCAG/APCA contrast failure, `375px` overflow trap, `transition: all`, missing `prefers-reduced-motion` | **Must fix (0 allowed)** |
| `warning` | Heading hierarchy skip, multiple `<h1>`, body `< 14px`, line length `> 85ch`, nested card-in-card, raw emoji chrome, AI-slop hero clichés | **Resolve or justify** |
| `note` | Minor rhythm/spacing variance, dense badge clustering | **Batch cleanup** |

## 375px Overflow Evaluation Check (Browser Console / Eval)

```js
() => ({
  innerWidth: window.innerWidth,
  scrollWidth: document.documentElement.scrollWidth,
  overflowPx: document.documentElement.scrollWidth - window.innerWidth
})
```

Gate passes only when `overflowPx <= 0`.
