# DTCG + Tailwind v4 `@theme` Reference

## W3C DTCG `tokens.json` Skeleton

```json
{
  "color": {
    "surface": {
      "light": { "$type": "color", "$value": "#F9F9F9", "$description": "Architectural light canvas" },
      "dark": { "$type": "color", "$value": "#0A0A0A", "$description": "Architectural dark canvas" }
    },
    "ink": {
      "light": { "$type": "color", "$value": "#111111", "$description": "Primary ink on #F9F9F9" },
      "dark": { "$type": "color", "$value": "#FAFAFA", "$description": "Primary ink on #0A0A0A" }
    }
  },
  "spacing": {
    "unit": { "$type": "dimension", "$value": "4px", "$description": "Base 4px rhythm" }
  }
}
```

## Tailwind v4 `@theme` Mapping

```css
@import "tailwindcss";

@theme {
  --color-canvas: var(--athena-canvas);
  --color-ink: var(--athena-ink);
  --color-border-hairline: var(--athena-border);
  --font-sans: "Inter", system-ui, sans-serif;
  --font-mono: "JetBrains Mono", monospace;
  --radius-sm: 4px;
  --radius-md: 8px;
}

:root {
  --athena-canvas: #F9F9F9;
  --athena-ink: #111111;
  --athena-border: #E4E4E7;
}

:root.dark, [data-theme="dark"] {
  --athena-canvas: #0A0A0A;
  --athena-ink: #FAFAFA;
  --athena-border: #262626;
}
```
