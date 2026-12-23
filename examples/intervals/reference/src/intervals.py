def merge(intervals):
    """Merge closed integer intervals that overlap or touch at an endpoint."""
    out = []
    for lo, hi in sorted(intervals):
        if lo > hi:
            raise ValueError("inverted interval")
        if out and lo <= out[-1][1]:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return out
