import { HttpError } from "../lib/errors";

/**
 * Map a thrown error to a JSON error response.
 * - `HttpError` → `{ error: { code, message, sources } }` with its own status.
 * - anything else → 500 `{ error: { code: "internal", message: "internal error" } }`.
 */
export function toErrorResponse(err: unknown): Response {
  if (err instanceof HttpError) {
    return Response.json(
      { error: { code: "http_error", message: err.message, sources: err.body } },
      { status: err.status },
    );
  }
  return Response.json(
    { error: { code: "internal", message: "internal error" } },
    { status: 500 },
  );
}
