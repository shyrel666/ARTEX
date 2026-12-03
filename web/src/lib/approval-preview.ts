const previewLimit = 200;
const graphemes =
  typeof Intl.Segmenter === "function" ? new Intl.Segmenter(undefined, { granularity: "grapheme" }) : null;

export function truncateApprovalPreview(value: string): string {
  // Browsers without Segmenter can still use the preview's CSS ellipsis.
  if (!graphemes || value.length <= previewLimit) return value;

  let count = 0;
  for (const { index } of graphemes.segment(value)) {
    if (count === previewLimit) return `${value.slice(0, index)}…`;
    count += 1;
  }
  return value;
}
