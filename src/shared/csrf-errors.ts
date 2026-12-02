/** Fixed diagnostic categories; never include submitted values in a reason. */
export const CSRF_FAILURE_CODES = [
  "CSRF_SCHEME_INVALID",
  "CSRF_ORIGIN_MISSING",
  "CSRF_ORIGIN_NULL",
  "CSRF_ORIGIN_MISMATCH",
  "CSRF_CROSS_SITE",
  "CSRF_COOKIE_MISSING",
  "CSRF_COOKIE_INVALID",
  "CSRF_TOKEN_MISSING",
  "CSRF_TOKEN_INVALID",
  "CSRF_TOKEN_MISMATCH",
] as const;

export type CsrfFailure = (typeof CSRF_FAILURE_CODES)[number];
