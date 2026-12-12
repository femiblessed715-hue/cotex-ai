interface Bucket {
  hits: number[];
}

/**
 * Small in-process sliding-window limiter. Deliberately dependency-free: the
 * deployment runs a single instance, and the limiter protects login/setup
 * endpoints against credential stuffing rather than acting as a WAF.
 */
export class RateLimiter {
  private readonly buckets = new Map<string, Bucket>();
  private lastSweep = Date.now();

  constructor(
    private readonly maxHits: number,
    private readonly windowMs: number,
  ) {}

  check(key: string): { allowed: boolean; retryAfterSeconds: number; remaining: number } {
    const now = Date.now();
    this.sweep(now);

    const bucket = this.buckets.get(key) ?? { hits: [] };
    bucket.hits = bucket.hits.filter((hit) => now - hit < this.windowMs);

    if (bucket.hits.length >= this.maxHits) {
      const oldest = bucket.hits[0] ?? now;
      const retryAfterSeconds = Math.max(1, Math.ceil((this.windowMs - (now - oldest)) / 1000));
      this.buckets.set(key, bucket);
      return { allowed: false, retryAfterSeconds, remaining: 0 };
    }

    bucket.hits.push(now);
    this.buckets.set(key, bucket);
    return {
      allowed: true,
      retryAfterSeconds: 0,
      remaining: Math.max(0, this.maxHits - bucket.hits.length),
    };
  }

  reset(key: string): void {
    this.buckets.delete(key);
  }

  private sweep(now: number): void {
    if (now - this.lastSweep < 60_000) return;
    this.lastSweep = now;
    for (const [key, bucket] of this.buckets) {
      const alive = bucket.hits.filter((hit) => now - hit < this.windowMs);
      if (alive.length === 0) this.buckets.delete(key);
      else bucket.hits = alive;
    }
  }
}
