fn percentile<T: Ord + Copy>(values: &[T], percentile: f64) -> T {
    let mut values = values.to_vec();
    values.sort_unstable();
    let rank = ((percentile * values.len() as f64).ceil() as usize).max(1);
    values[rank.saturating_sub(1).min(values.len() - 1)]
}

fn median_u128(values: &[u128]) -> f64 {
    let mut values = values.to_vec();
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[middle - 1] as f64 + values[middle] as f64) / 2.0
    } else {
        values[middle] as f64
    }
}

fn median_u64(values: &[u64]) -> f64 {
    let mut values = values.to_vec();
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[middle - 1] as f64 + values[middle] as f64) / 2.0
    } else {
        values[middle] as f64
    }
}

fn median_i128(values: &[i128]) -> f64 {
    let mut values = values.to_vec();
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[middle - 1] as f64 + values[middle] as f64) / 2.0
    } else {
        values[middle] as f64
    }
}

fn print_summary(label: &str, elapsed: &[u128], rss: &[u64]) {
    println!(
        "summary case={label} N={} elapsed_p50_ms={} elapsed_p95_ms={} rss_p50_kb={} rss_p95_kb={}",
        elapsed.len(),
        median_u128(elapsed),
        percentile(elapsed, 0.95),
        median_u64(rss),
        percentile(rss, 0.95),
    );
}
