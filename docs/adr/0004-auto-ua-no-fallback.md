# `target=auto` never falls back to Clash

When a request asks for `target=auto`, the target is mapped from the client's `User-Agent` via a fixed table; a `User-Agent` that matches nothing is an explicit error, never a silent default to `clash`. Emitting the wrong client's config is worse than refusing, so the table is the only source of truth.
