/**
 * Session-secret policy.
 *
 * `SESSION_SECRET` is the root of trust for two things:
 *   1. the session cookie namespace of this deployment, and
 *   2. the AES-256-GCM key that protects stored provider credentials at rest
 *      (see `deriveKey` in `lib/crypto.ts`).
 *
 * In production the value must be supplied by the hosting environment, must be
 * long enough and must carry real entropy. CORTEX never generates a production
 * secret at startup: doing so would silently invalidate every session and make
 * previously encrypted credentials undecryptable on the next restart.
 *
 * Nothing in this module logs, returns or persists the secret value itself; the
 * assessment only exposes non-reversible measurements.
 */

export const MIN_SESSION_SECRET_LENGTH = 32;
export const MIN_SESSION_SECRET_ENTROPY_BITS_PER_CHAR = 3;
export const MIN_SESSION_SECRET_DISTINCT_CHARS = 12;

/** Substrings that indicate a placeholder rather than a generated secret. */
const WEAK_MARKERS = [
  'changeme',
  'change-me',
  'change_me',
  'replaceme',
  'replace-me',
  'replace_me',
  'placeholder',
  'your-secret',
  'yoursecret',
  'your_secret',
  'secret123',
  'password',
  'example',
  'sample',
  'test-secret',
  'testsecret',
  'dev-secret',
  'devsecret',
  'cortex-secret',
  'cortexsecret',
  'insecure',
  'not-a-secret',
  'notasecret',
  'supersecret',
  '1234567890',
];

export interface SecretAssessment {
  ok: boolean;
  /** Human-readable, value-free reason when `ok` is false. */
  reason: string | null;
  entropyBitsPerChar: number;
  distinctChars: number;
  length: number;
}

/** Shannon entropy per character; a random base64url secret scores ≈ 5–6. */
export function shannonEntropyBitsPerChar(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1);
  let bits = 0;
  for (const count of counts.values()) {
    const probability = count / value.length;
    bits -= probability * Math.log2(probability);
  }
  return bits;
}

/**
 * Assesses a candidate secret. The returned object never contains the value, so
 * it is safe to log or surface in a startup error message.
 */
export function assessSessionSecret(secret: string | null | undefined): SecretAssessment {
  const value = secret ?? '';
  const entropy = shannonEntropyBitsPerChar(value);
  const distinct = new Set(value).size;
  const measurements = {
    entropyBitsPerChar: Number(entropy.toFixed(3)),
    distinctChars: distinct,
    length: value.length,
  };

  const fail = (reason: string): SecretAssessment => ({ ok: false, reason, ...measurements });

  if (value.length === 0) return fail('the value is empty');
  if (value !== value.trim()) return fail('the value has leading or trailing whitespace');
  if (value.length < MIN_SESSION_SECRET_LENGTH) {
    return fail(`it must be at least ${MIN_SESSION_SECRET_LENGTH} characters long`);
  }

  const lowered = value.toLowerCase();
  if (WEAK_MARKERS.some((marker) => lowered.includes(marker))) {
    return fail('it contains a well-known placeholder or low-entropy phrase');
  }
  if (distinct < MIN_SESSION_SECRET_DISTINCT_CHARS) {
    return fail(`it must contain at least ${MIN_SESSION_SECRET_DISTINCT_CHARS} distinct characters`);
  }
  if (entropy < MIN_SESSION_SECRET_ENTROPY_BITS_PER_CHAR) {
    return fail(
      `its measured entropy is ${entropy.toFixed(2)} bits per character, below the required ${MIN_SESSION_SECRET_ENTROPY_BITS_PER_CHAR}`,
    );
  }

  return { ok: true, reason: null, ...measurements };
}
