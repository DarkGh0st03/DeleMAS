/** Descriptive statistics over finite numbers; null values are counted as missing, never as zero. */
export function describe(values) {
  const xs = values.filter(v => typeof v === "number" && Number.isFinite(v)).sort((a, b) => a - b);
  const missing = values.length - xs.length;
  if (!xs.length) return {count: 0, missing, mean: null, median: null, sd: null, min: null, max: null, sum: null,
    p90: null, p95: null};
  const sum = xs.reduce((a, b) => a + b, 0), mean = sum / xs.length;
  const mid = Math.floor(xs.length / 2);
  const median = xs.length % 2 ? xs[mid] : (xs[mid - 1] + xs[mid]) / 2;
  const sd = xs.length > 1 ? Math.sqrt(xs.reduce((a, x) => a + (x - mean) ** 2, 0) / (xs.length - 1)) : null;
  const r = v => v === null ? null : Math.round(v * 1000) / 1000;
  // Nearest-rank percentiles; reported only with at least 10 samples.
  const pct = q => xs.length >= 10 ? r(xs[Math.min(xs.length - 1, Math.ceil(q * xs.length) - 1)]) : null;
  return {count: xs.length, missing, mean: r(mean), median: r(median), sd: r(sd), min: r(xs[0]), max: r(xs.at(-1)), sum: r(sum),
    p90: pct(0.9), p95: pct(0.95)};
}

/** Sum of known values with the number of unknown ones (an unknown is never zero). */
export function knownSum(values) {
  const known = values.filter(v => typeof v === "number" && Number.isFinite(v));
  return {sum: known.length ? known.reduce((a, b) => a + b, 0) : null, known: known.length, unknown: values.length - known.length};
}
