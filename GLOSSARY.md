# subscribe-converter

A service that ingests heterogeneous proxy subscriptions and re-emits them as a target client's config.

## Language

**Source**:
An input the service converts: either a single **Share link** or a **Subscription URL**.

**Share link**:
A single proxy URI (e.g. `vless://…`, `ss://…`, `vmess://…`).

**Subscription URL**:
A remote `http(s)://` URL whose response body is a **Format** (base64, clash-yaml, singbox-json, or plain link-list).

**Proxy**:
A normalized, protocol-tagged record of one proxy server (server, port, credentials, transport), the unit of the domain model.
_Avoid_: node, outbound, config entry

**Profile**:
The ordered list of **Proxy**s produced from all **Source**s of one request.

**Protocol**:
A proxy protocol (`ss`, `vmess`, `vless`, `trojan`, `hysteria2`, `tuic`). A **Proxy** has exactly one **Protocol**.

**Format**:
A container/serialization of **Proxy**s (link-list, base64, clash-yaml, singbox-json). Orthogonal to **Protocol**.

**Codec**:
The per-**Protocol** unit that translates between a **Proxy** and every **Format**.

**Target**:
The output client spec a request asks for (`clash` or `singbox`).

**Template**:
A built-in skeleton (proxy-groups, rules, dns) that an emitted config is filled into.

**Warning**:
A non-fatal conversion problem (dropped field, failed source, name collision), surfaced via `X-Convert-Warnings`.
