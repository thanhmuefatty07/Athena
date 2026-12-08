export type StudioTheme = 'light' | 'dark' | 'cobalt';

export interface ThemeMeta {
  id: StudioTheme;
  label: string;
  shortLabel: string;
  description: string;
  canvasHex: string;
  surfaceHex: string;
  inkHex: string;
  accentHex: string;
  emberHex: string;
}

export const STUDIO_THEMES: ThemeMeta[] = [
  {
    id: 'light',
    label: 'Blueprint Light',
    shortLabel: 'Blueprint',
    description: 'Archival alabaster registration grid with cobalt and burnt-ember accents',
    canvasHex: '#F8F8F7',
    surfaceHex: '#FFFFFF',
    inkHex: '#141417',
    accentHex: '#1D4ED8',
    emberHex: '#C2410C',
  },
  {
    id: 'dark',
    label: 'Obsidian Dark',
    shortLabel: 'Obsidian',
    description: 'Midnight obsidian telemetry surface with directional beam lighting',
    canvasHex: '#0B0D12',
    surfaceHex: '#12161F',
    inkHex: '#F3F5F8',
    accentHex: '#60A5FA',
    emberHex: '#FB923C',
  },
  {
    id: 'cobalt',
    label: 'Cobalt Studio',
    shortLabel: 'Cobalt',
    description: 'Architectural royal cobalt perspective chamber with crisp white workbench sheets',
    canvasHex: '#1235B8',
    surfaceHex: '#FFFFFF',
    inkHex: '#10162F',
    accentHex: '#1235B8',
    emberHex: '#B83B0A',
  },
];

export function toBinaryChartTheme(theme: StudioTheme): 'light' | 'dark' {
  return theme === 'dark' ? 'dark' : 'light';
}
