interface DotIconProps {
  className?: string;
}

function renderMatrix5x5(rows: readonly string[], className?: string) {
  const cells: Array<{ x: number; y: number; dim: boolean }> = [];
  for (let r = 0; r < 5; r += 1) {
    const line = rows[r] || '';
    for (let c = 0; c < 5; c += 1) {
      const ch = line[c];
      if (ch === '#' || ch === '.') {
        cells.push({ x: 2 + c * 3.5, y: 2 + r * 3.5, dim: ch === '.' });
      }
    }
  }

  return (
    <svg
      viewBox="0 0 20 20"
      width="16"
      height="16"
      fill="currentColor"
      aria-hidden="true"
      focusable="false"
      className={className}
    >
      {cells.map((cell) => (
        <rect
          key={`${cell.x}-${cell.y}`}
          x={cell.x}
          y={cell.y}
          width="2.4"
          height="2.4"
          rx="0.55"
          opacity={cell.dim ? 0.35 : 1}
        />
      ))}
    </svg>
  );
}

export function DotIconSearch({ className }: DotIconProps) {
  return renderMatrix5x5(['.##..', '#..#.', '#..#.', '.###.', '...##'], className);
}

export function DotIconExtract({ className }: DotIconProps) {
  return renderMatrix5x5(['#####', '#...#', '###..', '#....', '####.'], className);
}

export function DotIconStream({ className }: DotIconProps) {
  return renderMatrix5x5(['..#..', '.#.#.', '#...#', '.#.#.', '..#..'], className);
}

export function DotIconTokens({ className }: DotIconProps) {
  return renderMatrix5x5(['##.##', '##.##', '.....', '##.##', '##.##'], className);
}

export function DotIconQa({ className }: DotIconProps) {
  return renderMatrix5x5(['#.#.#', '.#.#.', '#.#.#', '.#.#.', '#.#.#'], className);
}

export function DotIconFlow({ className }: DotIconProps) {
  return renderMatrix5x5(['##...', '.#.#.', '...##', '.#.#.', '##...'], className);
}

export function DotIconSkills({ className }: DotIconProps) {
  return renderMatrix5x5(['.###.', '#.#.#', '#.###', '.###.', '..#..'], className);
}

export function DotIconTerminal({ className }: DotIconProps) {
  return renderMatrix5x5(['#....', '.#...', '..#..', '.#...', '#.###'], className);
}

export function StarCrosshairSvg({ className }: DotIconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      width="16"
      height="16"
      fill="currentColor"
      aria-hidden="true"
      focusable="false"
      className={className}
    >
      <path d="M12 1.5C12.7 7.6 16.4 11.3 22.5 12C16.4 12.7 12.7 16.4 12 22.5C11.3 16.4 7.6 12.7 1.5 12C7.6 11.3 11.3 7.6 12 1.5Z" />
    </svg>
  );
}

export function AthenaEmblemSvg({ className }: DotIconProps) {
  return (
    <svg
      viewBox="0 0 28 28"
      width="24"
      height="24"
      fill="none"
      aria-hidden="true"
      focusable="false"
      className={className}
    >
      <rect
        x="1"
        y="1"
        width="26"
        height="26"
        rx="4"
        stroke="currentColor"
        strokeOpacity="0.28"
        strokeWidth="1.2"
      />
      <path
        d="M14 5.5L21.5 21.5H18.4L16.7 17.7H11.3L9.6 21.5H6.5L14 5.5ZM14 10.6L12.4 14.7H15.6L14 10.6Z"
        fill="currentColor"
      />
    </svg>
  );
}
