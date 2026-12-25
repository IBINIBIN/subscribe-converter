/** Per-source fetch failure (blocked URL, timeout, body cap, non-2xx). */
export class SourceError extends Error {
  code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "SourceError";
    this.code = code;
  }
}

/** Request-level HTTP failure mapped to a JSON error response by the API layer. */
export class HttpError extends Error {
  status: number;
  body: unknown;

  constructor(status: number, message: string, body: unknown = undefined) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.body = body;
  }
}
