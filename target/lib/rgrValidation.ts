/*
 * RGR variant 7 (injections) — input validation helpers.
 *
 * These helpers implement a "positive" (allow-list / type-enforcing) validation
 * model used by the injection fixes: request-controlled values that reach a
 * database query must be scalars of the expected type, never objects that could
 * carry NoSQL query operators (e.g. {$ne: -1}, {$where: '...'}).
 */

/** True only for a primitive string. Objects/arrays (NoSQL operator payloads) are rejected. */
export function isPlainString (value: unknown): value is string {
  return typeof value === 'string'
}

/** Parse a strictly non-negative integer id, or return null for anything else. */
export function toIntegerId (value: unknown): number | null {
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0) {
    return value
  }
  if (typeof value === 'string' && /^\d{1,15}$/.test(value)) {
    return Number(value)
  }
  return null
}

/**
 * Reject values that are not plain scalars, so a JSON body like {"id": {"$ne": -1}}
 * cannot be forwarded as a selector into a document query.
 */
export function isScalar (value: unknown): value is string | number | boolean {
  const t = typeof value
  return t === 'string' || t === 'number' || t === 'boolean'
}
