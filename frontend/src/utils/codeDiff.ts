/** Comparación de fragmentos de código, nunca un parche aplicable automáticamente. */
export type DiffKind = "context" | "removed" | "added";
export type DiffLine = {
  kind: DiffKind;
  before: number | null;
  after: number | null;
  text: string;
};
export type DiffView = {
  lines: DiffLine[];
  added: number;
  removed: number;
  truncated: boolean;
};

const MAX_LINES_PER_SIDE = 120;

export function diffCodeFragments(
  previous: string[],
  proposed: string[],
  firstPreviousLine: number,
): DiffView {
  const oldLines = previous.slice(0, MAX_LINES_PER_SIDE);
  const newLines = proposed.slice(0, MAX_LINES_PER_SIDE);
  const n = oldLines.length;
  const m = newLines.length;
  // LCS exacto y acotado: solo visualiza cambios entre los dos fragmentos.
  const lcs: number[][] = Array.from(
    { length: n + 1 }, () => Array<number>(m + 1).fill(0),
  );
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      lcs[i][j] = oldLines[i] === newLines[j]
        ? 1 + lcs[i + 1][j + 1]
        : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }
  let i = 0;
  let j = 0;
  let added = 0;
  let removed = 0;
  const lines: DiffLine[] = [];
  while (i < n || j < m) {
    if (i < n && j < m && oldLines[i] === newLines[j]) {
      lines.push({ kind: "context", before: firstPreviousLine + i, after: j + 1, text: oldLines[i] });
      i++; j++;
    } else if (i < n && (j === m || lcs[i + 1][j] >= lcs[i][j + 1])) {
      lines.push({ kind: "removed", before: firstPreviousLine + i, after: null, text: oldLines[i] });
      removed++; i++;
    } else {
      lines.push({ kind: "added", before: null, after: j + 1, text: newLines[j] });
      added++; j++;
    }
  }
  return {
    lines, added, removed,
    truncated: previous.length > MAX_LINES_PER_SIDE || proposed.length > MAX_LINES_PER_SIDE,
  };
}
