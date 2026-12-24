/// Merge closed integer intervals that overlap or touch at an endpoint.
pub fn merge(intervals: &[[i64; 2]]) -> Result<Vec<[i64; 2]>, String> {
    let mut sorted = intervals.to_vec();
    sorted.sort();
    let mut out: Vec<[i64; 2]> = vec![];
    for [lo, hi] in sorted {
        if lo > hi {
            return Err("inverted interval".into());
        }
        match out.last_mut() {
            Some(last) if lo <= last[1] => last[1] = last[1].max(hi),
            _ => out.push([lo, hi]),
        }
    }
    Ok(out)
}
