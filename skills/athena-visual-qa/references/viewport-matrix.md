# Visual QA Viewport & Gate Matrix

| Viewport | Logical Size | DPR | Physical Output | Purpose |
|---|---|---|---|---|
| Mobile | `375x812` | `2x` | `750x1624` | Overflow, touch layout, narrow header wrap |
| Tablet | `768x1024` | `2x` | `1536x2048` | Breakpoint transition & grid collapse |
| Laptop | `1280x800` | `2x` | `2560x1600` | Above-the-fold density & nav fit |
| Desktop | `1440x900` | `2x` | `2880x1800` | Full layout symmetry & DSU diff check |

## Loop & Evidence Rules

- **Color schemes per viewport:** `light` (`#F9F9F9`) and `dark` (`#0A0A0A`) = 8 captures per route.
- **Iteration cap:** `<= 3` author -> critic cycles.
- **Perceptual diff output:** SSIM (`0.0..=1.0`), AA-filtered mismatch %, and top DSU bounding boxes (`x, y, width, height, changed_pixels`).
