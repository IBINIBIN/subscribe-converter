# Stateless open API with a mandatory SSRF guard

The service is a public, unauthenticated GET API with no persistence — Workers Cache API only — and a hardcoded **Template**; no web UI, no DB. Because it fetches user-supplied **Subscription URL**s server-side, an SSRF guard (public https only, rejecting private/loopback/link-local/metadata addresses, 5 MB response cap, fetch timeout) is mandatory on every outbound fetch.
