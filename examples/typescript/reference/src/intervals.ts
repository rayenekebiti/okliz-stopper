type Interval = [number, number];

/** Merge closed integer intervals that overlap or touch at an endpoint. */
export function merge(intervals: Interval[]): Interval[] {
  const out: Interval[] = [];
  for (const [lo, hi] of [...intervals].sort(([a], [b]) => a - b)) {
    if (lo > hi) throw new RangeError("inverted interval");
    const last = out.at(-1);
    if (last && lo <= last[1]) last[1] = Math.max(last[1], hi);
    else out.push([lo, hi]);
  }
  return out;
}
