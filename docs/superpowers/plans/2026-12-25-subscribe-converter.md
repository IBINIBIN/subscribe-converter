# subscribe-converter Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Cloudflare Worker (Node + TS) GET API that fetches one or more subscription sources, normalizes every proxy into a single domain model, and emits a target client config (Clash YAML / sing-box JSON).

**Architecture:** Pure-TS core with three orthogonal layers — `model` (discriminated-union `Proxy` + `Profile`), `formats` (container sniffing + parse/emit: link-list / base64 / clash-yaml / singbox-json), and `codecs` (one object per protocol fronting every format). A `pipeline` orchestrates fetch → sniff → parse → dedupe → emit. A tiny Hono `api` exposes `GET /sub`; everything is stateless (only Workers Cache API) with no web UI, no DB.

**Tech Stack:** TypeScript, Hono, wrangler, js-yaml, vitest (+ `@cloudflare/vitest-pool-workers` for Worker tests), pnpm.

**Spec:** This plan is the spec (design settled by prior grilling). Domain glossary + ADRs will be created in Task 0.

## Global Constraints

- Language: **TypeScript** on **Cloudflare Workers** (Node-compatible runtime, `nodejs_compat` flag enabled).
- HTTP layer: **Hono**. Deploy via **wrangler**.
- Package manager: **pnpm**.
- No web UI, no HTML, no static assets — **REST API only**.
- **No authentication / access token** — public GET API.
- **No persistence**: no D1, no Durable Objects, no KV. Only Workers **Cache API** (transient). Config skeleton (proxy-groups/rules) is **hardcoded** in code; `template` query accepts built-in preset names only.
- **SSRF guard is mandatory** on every server-side fetch: public https only; reject private/loopback/link-local/metadata IPs and hostnames; 5 MB response cap; fetch timeout.
- Supported **protocols (v1)**: `ss`, `vmess`, `vless` (+reality), `trojan`, `hysteria2`, `tuic`. (`ssr`, `wireguard` left as extension slots.)
- Supported **targets**: `clash` (Mihomo YAML), `singbox` (sing-box JSON). `target=auto` maps by User-Agent; **unknown UA → error, never defaults to clash**.
- **Input sources**: (1) single share link, (2) subscription URL whose response body is auto-sniffed into base64 / clash-yaml / singbox-json / plain link-list. **Never** accept raw base64/yaml inlined in the query.
- **Failure semantics**: per-source tolerance; convert what's convertible; count dropped nodes and report via `X-Convert-Warnings` header; only fail overall if **all** sources fail. Never silently drop.
- **Response**: raw config file body; `Content-Type` by target (`clash`→`text/yaml`, `singbox`→`application/json`); **no timestamp/comment header** (cache-friendly).
- Source dedupe key = `(protocol, server, port, canonical-credential)`; name collision (same name, different key) → disambiguate with suffix; **first occurrence wins**.
- **Verification default**: `/sub` is reached via `wrangler dev` or the `fetchApp` test harness; no network in tests (mock remote subscriptions via `globalThis.fetch`).
- Full protocol/format field names are pinned in the `GLOSSARY.md` and per-codec tasks below; the six protocol codecs and the two emitters must round-trip against gold-standard fixtures.

## Review Focus

- **Malformed base64 padding/whitespace in subscription bodies** — a valid subscription often omits `=` padding and wraps lines; expected: decode cleanly (padding-normalized, newline-tolerant), not throw.
- **`vless` REALITY / `transport` variants** — a vless link with `security=reality&flow=xtls-rprx-vision` and a `transport` param must survive link→model→both emitters without dropping reality keys; expected: full fidelity or a warning, never a silent field drop.
- **Duplicate/conflicting nodes across merged sources** — two sources with the same `server:port:uuid` should collapse to one; same name but different credential should disambiguate. Expected: deterministic, order-stable merge.
- **`target=auto` with unknown User-Agent** — must abort with an error, not emit clash. Expected: explicit error, no output.
- **SSRF via subscription URL** — a `url` pointing at `127.0.0.1`, `169.254.169.254`, `10.x`, or a non-https scheme must be blocked before fetch. Expected: per-source error, never a fetch to the internal target.
- **One failing source among several** — a dead URL alongside a healthy one should still return 200 with the healthy nodes and a warning count. Expected: partial success, not 5xx.

---

### Task 0: Project scaffold + docs (GLOSSARY + ADRs)

**Files:**
- Create: `package.json`
- Create: `tsconfig.json`
- Create: `wrangler.jsonc`
- Create: `vitest.config.ts`
- Create: `.gitignore`
- Create: `GLOSSARY.md`
- Create: `docs/adr/0001-node-list-ir.md`
- Create: `docs/adr/0002-codec-per-protocol.md`
- Create: `docs/adr/0003-format-protocol-orthogonal.md`
- Create: `docs/adr/0004-auto-ua-no-fallback.md`
- Create: `docs/adr/0005-stateless-ssrf-open-api.md`

**Interfaces:**
- Consumes: nothing.
- Produces: buildable Worker project with `pnpm test` and `pnpm dev` scripts and the domain vocabulary all later tasks reference.

- [ ] **Step 1: Write `package.json`**

```json
{
  "name": "subscribe-converter",
  "private": true,
  "type": "module",
  "scripts": {
    "dev": "wrangler dev",
    "deploy": "wrangler deploy",
    "test": "vitest run",
    "typecheck": "tsc --noEmit"
  },
  "dependencies": {
    "hono": "^4",
    "js-yaml": "^4"
  },
  "devDependencies": {
    "@cloudflare/vitest-pool-workers": "^0.15",
    "@cloudflare/workers-types": "^4",
    "typescript": "^5",
    "vitest": "~4.1.11",
    "wrangler": "^4"
  }
}
```

- [ ] **Step 2: Write `tsconfig.json`**

```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "Bundler",
    "strict": true,
    "noUncheckedIndexedAccess": true,
    "skipLibCheck": true,
    "types": ["@cloudflare/workers-types", "vitest/globals"],
    "lib": ["ES2022"]
  },
  "include": ["src", "test"]
}
```

- [ ] **Step 3: Write `wrangler.jsonc`**

```jsonc
{
  "name": "subscribe-converter",
  "main": "src/index.ts",
  "compatibility_date": "2026-01-01",
  "compatibility_flags": ["nodejs_compat"]
}
```

- [ ] **Step 4: Write `vitest.config.ts`**

```ts
import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
    }),
  ],
});
```

- [ ] **Step 5: Write `.gitignore`**

```
node_modules
.wrangler
dist
```

- [ ] **Step 6: Write `GLOSSARY.md`** (domain vocabulary, no impl details)

```md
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
```

- [ ] **Step 7: Write the five ADRs** (one paragraph each, per ADR-FORMAT.md)

- `0001-node-list-ir.md` — IR is a `Profile` of `Proxy`s (node list + minimal metadata), not a full client config; grouping/rules are a separate Template layer.
- `0002-codec-per-protocol.md` — Each Protocol is one Codec object covering every Format's parse/emit plus `credentialKey`; adding a protocol touches one file. Accepted criterion: "new protocol = one file".
- `0003-format-protocol-orthogonal.md` — Format (container) and Protocol are orthogonal dimensions; Formats own container traversal, Codecs own per-protocol field mapping.
- `0004-auto-ua-no-fallback.md` — `target=auto` maps User-Agent via a fixed table; an unmatched UA is an error, never a silent default to clash.
- `0005-stateless-ssrf-open-api.md` — No auth, no persistence (Cache API only), hardcoded Template; mandatory SSRF guard because the service fetches user-supplied URLs server-side.

- [ ] **Step 8: Install and verify**

Run: `pnpm install`
Expected: install succeeds.

Run: `pnpm typecheck`
Expected: exits 0 (no source yet is fine).

- [ ] **Step 9: Commit**

```bash
git init
git add -A
git commit -m "chore: scaffold worker project, glossary, adrs"
```

---

### Task 1: Domain model — `Proxy` union, `Profile`, `Warning`

**Files:**
- Create: `src/model/proxy.ts`
- Create: `src/model/profile.ts`
- Test: `test/model/types.test.ts`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `type ProtocolId = 'ss' | 'vmess' | 'vless' | 'trojan' | 'hysteria2' | 'tuic'`
  - `interface TlsOptions { sni?: string; alpn?: string[]; insecure?: boolean; fingerprint?: string; reality?: { publicKey: string; shortId?: string } }`
  - `interface TransportOptions { type: 'ws' | 'grpc' | 'h2' | 'http'; path?: string; host?: string; serviceName?: string }`
  - `interface ProxyBase { name: string; server: string; port: number; tls?: TlsOptions; transport?: TransportOptions }`
  - `interface SsProxy extends ProxyBase { protocol: 'ss'; method: string; password: string }`
  - `interface VmessProxy extends ProxyBase { protocol: 'vmess'; uuid: string; alterId?: number; cipher?: string }`
  - `interface VlessProxy extends ProxyBase { protocol: 'vless'; uuid: string; flow?: string }`
  - `interface TrojanProxy extends ProxyBase { protocol: 'trojan'; password: string }`
  - `interface Hysteria2Proxy extends ProxyBase { protocol: 'hysteria2'; password: string; obfs?: string; upMbps?: number; downMbps?: number }`
  - `interface TuicProxy extends ProxyBase { protocol: 'tuic'; uuid: string; password: string; congestionControl?: string; udpRelayMode?: string }`
  - `type Proxy = SsProxy | VmessProxy | VlessProxy | TrojanProxy | Hysteria2Proxy | TuicProxy`
  - `interface Warning { code: string; message: string; source?: string }`
  - `interface Profile { proxies: Proxy[]; warnings: Warning[] }`

- [ ] **Step 1: Write the failing test** — `test/model/types.test.ts`

```ts
import { describe, it, expect } from "vitest";
import type { Proxy, Profile, SsProxy } from "../../src/model/proxy";

describe("Proxy model", () => {
  it("narrows on protocol discriminator", () => {
    const p: Proxy = {
      protocol: "ss", name: "HK", server: "1.2.3.4", port: 8388,
      method: "aes-256-gcm", password: "pw",
    };
    expect(p.protocol).toBe("ss");
    if (p.protocol === "ss") {
      const s: SsProxy = p;
      expect(s.method).toBe("aes-256-gcm");
    }
  });

  it("Profile holds proxies and warnings", () => {
    const prof: Profile = { proxies: [], warnings: [] };
    expect(prof.proxies).toHaveLength(0);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pnpm test test/model/types.test.ts`
Expected: FAIL (cannot find module `../../src/model/proxy`).

- [ ] **Step 3: Write `src/model/proxy.ts`** with the types above (export all interfaces + `ProtocolId` + `Proxy`).

- [ ] **Step 4: Write `src/model/profile.ts`** exporting `Warning` and `Profile` (import `Proxy` from `./proxy`).

- [ ] **Step 5: Run test to verify it passes**

Run: `pnpm test test/model/types.test.ts`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add src/model test/model
git commit -m "feat(model): add Proxy union, Profile, Warning"
```

---

### Task 2: Codec contract + registry

**Files:**
- Create: `src/codecs/types.ts`
- Create: `src/codecs/index.ts`
- Test: `test/codecs/registry.test.ts`

**Interfaces:**
- Consumes: `Proxy`, `ProtocolId` from `src/model/proxy`.
- Produces:
  - `interface LinkCodec { parseLink(text: string): Proxy | null; emitLink(p: Proxy): string | null }`
  - `interface ClashCodec { parseClash(obj: unknown): Proxy | null; emitClash(p: Proxy): Record<string, unknown> | null }`
  - `interface SingboxCodec { parseSingbox(obj: unknown): Proxy | null; emitSingbox(p: Proxy): Record<string, unknown> | null }`
  - `interface Codec extends LinkCodec, ClashCodec, SingboxCodec { protocol: ProtocolId; credentialKey(p: Proxy): string }`
  - `const registry: Map<ProtocolId, Codec>`
  - `function registerCodec(c: Codec): void`
  - `function getCodec(p: ProtocolId): Codec | undefined`
  - `function allCodecs(): Codec[]`

- [ ] **Step 1: Write the failing test** — `test/codecs/registry.test.ts`

```ts
import { describe, it, expect } from "vitest";
import { registerCodec, getCodec, allCodecs } from "../../src/codecs";

describe("codec registry", () => {
  it("registers and retrieves a codec", () => {
    const fake = {
      protocol: "ss" as const,
      parseLink: () => null, emitLink: () => null,
      parseClash: () => null, emitClash: () => null,
      parseSingbox: () => null, emitSingbox: () => null,
      credentialKey: (p: any) => `${p.method}:${p.password}`,
    };
    registerCodec(fake);
    expect(getCodec("ss")).toBeDefined();
    expect(allCodecs().some(c => c.protocol === "ss")).toBe(true);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pnpm test test/codecs/registry.test.ts`
Expected: FAIL (module not found).

- [ ] **Step 3: Write `src/codecs/types.ts`** with the codec interfaces above.

- [ ] **Step 4: Write `src/codecs/index.ts`** with `registry` Map, `registerCodec` (sets by `c.protocol`), `getCodec`, `allCodecs` (`[...registry.values()]`).

- [ ] **Step 5: Run test to verify it passes**

Run: `pnpm test test/codecs/registry.test.ts`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add src/codecs test/codecs
git commit -m "feat(codecs): add codec contract and registry"
```

---

### Task 3: Codec — shadowsocks (`ss`)

**Files:**
- Create: `src/codecs/ss.ts`
- Modify: `src/codecs/index.ts` (import + `registerCodec(ssCodec)`)
- Test: `test/codecs/ss.test.ts`

**Interfaces:**
- Consumes: `Codec`, `SsProxy`, `Proxy`.
- Produces: `export const ssCodec: Codec` (protocol `'ss'`).
- Field mapping (pinned):
  - link: `ss://BASE64(method:password)@server:port#name` (SIP002; also tolerate plain `method:password` userinfo). Parse base64 userinfo `method:password`, host, port, `#name` (url-decoded).
  - clash: `{ name, type: 'ss', server, port, cipher: method, password }` (`cipher` = `method`).
  - singbox: `{ type: 'shadowsocks', tag: name, server, server_port: port, method, password }`.
  - `credentialKey`: `${method}:${password}`.

- [ ] **Step 1: Write the failing test** — `test/codecs/ss.test.ts`

```ts
import { describe, it, expect } from "vitest";
import { ssCodec } from "../../src/codecs/ss";

const sip002 = "ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK%2001";

describe("ss codec", () => {
  it("parses SIP002 link", () => {
    const p = ssCodec.parseLink(sip002);
    expect(p).toMatchObject({ protocol: "ss", server: "1.2.3.4", port: 8388, method: "aes-256-gcm", password: "pass", name: "HK 01" });
  });
  it("emits clash", () => {
    const p = ssCodec.parseLink(sip002)!;
    expect(ssCodec.emitClash(p)).toMatchObject({ type: "ss", server: "1.2.3.4", port: 8388, cipher: "aes-256-gcm", password: "pass", name: "HK 01" });
  });
  it("emits singbox", () => {
    const p = ssCodec.parseLink(sip002)!;
    expect(ssCodec.emitSingbox(p)).toMatchObject({ type: "shadowsocks", server: "1.2.3.4", server_port: 8388, method: "aes-256-gcm", password: "pass", tag: "HK 01" });
  });
  it("parses clash", () => {
    const p = ssCodec.parseClash({ name: "HK", type: "ss", server: "1.2.3.4", port: 8388, cipher: "aes-256-gcm", password: "pw" });
    expect(p).toMatchObject({ protocol: "ss", method: "aes-256-gcm", password: "pw" });
  });
  it("parses singbox", () => {
    const p = ssCodec.parseSingbox({ type: "shadowsocks", tag: "HK", server: "1.2.3.4", server_port: 8388, method: "aes-256-gcm", password: "pw" });
    expect(p).toMatchObject({ protocol: "ss", server: "1.2.3.4", port: 8388 });
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pnpm test test/codecs/ss.test.ts`
Expected: FAIL (module not found).

- [ ] **Step 3: Implement `src/codecs/ss.ts`** — `ssCodec: Codec`. Use a shared `decodeBase64Flexible()` helper (Task 8 `src/lib/util.ts`) — for now inline a small padding-tolerant base64 decoder. `parseLink` must `return null` on non-`ss://` or malformed input (never throw). Emitters return `null` if `p.protocol !== 'ss'`.

- [ ] **Step 4: Register** — in `src/codecs/index.ts` add `import { ssCodec } from './ss'; registerCodec(ssCodec);`.

- [ ] **Step 5: Run test to verify it passes**

Run: `pnpm test test/codecs/ss.test.ts`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add src/codecs/ss.ts src/codecs/index.ts test/codecs/ss.test.ts
git commit -m "feat(codec): shadowsocks codec"
```

---

### Task 4: Codec — vmess

**Files:**
- Create: `src/codecs/vmess.ts`
- Modify: `src/codecs/index.ts`
- Test: `test/codecs/vmess.test.ts`

**Interfaces:**
- Consumes: `Codec`, `VmessProxy`, `Proxy`.
- Produces: `export const vmessCodec: Codec` (protocol `'vmess'`).
- Field mapping (pinned):
  - link: `vmess://BASE64(json)` where json = `{ v, ps, add, port, id, aid, scy, net, type, host, path, tls, sni, alpn }`. `ps`→name, `add`→server, `port`→port (string→number), `id`→uuid, `aid`→alterId, `scy`→cipher, `net`→transport.type (tcp→none, ws→ws, grpc→grpc, h2→h2), `host`→transport.host, `path`→transport.path, `tls`==='tls'→tls, `sni`→tls.sni.
  - clash: `{ name, type: 'vmess', server, port, uuid, alterId, cipher, tls?: true, servername?, network?, ws-opts?: { path, headers: { Host } }, ... }`.
  - singbox: `{ type: 'vmess', tag, server, server_port, uuid, alter_id, security, tls?, transport? }`.
  - `credentialKey`: `${uuid}`.
  - Link emit: base64 of a vmess json object (round-trip with parseLink).

- [ ] **Step 1: Write the failing test** — `test/codecs/vmess.test.ts`

```ts
import { describe, it, expect } from "vitest";
import { vmessCodec } from "../../src/codecs/vmess";

const vmessJson = { v: "2", ps: "US", add: "9.9.9.9", port: "443", id: "uuid-1", aid: "0", scy: "auto", net: "ws", type: "none", host: "h.com", path: "/ws", tls: "tls", sni: "h.com" };
const vmessLink = "vmess://" + Buffer.from(JSON.stringify(vmessJson)).toString("base64");

describe("vmess codec", () => {
  it("parses share link", () => {
    const p = vmessCodec.parseLink(vmessLink);
    expect(p).toMatchObject({ protocol: "vmess", server: "9.9.9.9", port: 443, uuid: "uuid-1", name: "US" });
    expect((p as any).transport).toMatchObject({ type: "ws", host: "h.com", path: "/ws" });
    expect((p as any).tls).toMatchObject({ sni: "h.com" });
  });
  it("emits clash with ws-opts", () => {
    const p = vmessCodec.parseLink(vmessLink)!;
    expect(vmessCodec.emitClash(p)).toMatchObject({ type: "vmess", uuid: "uuid-1", network: "ws", "ws-opts": { path: "/ws", headers: { Host: "h.com" } } });
  });
  it("emits singbox", () => {
    const p = vmessCodec.parseLink(vmessLink)!;
    expect(vmessCodec.emitSingbox(p)).toMatchObject({ type: "vmess", uuid: "uuid-1", transport: { type: "ws", path: "/ws" } });
  });
  it("round-trips to link", () => {
    const p = vmessCodec.parseLink(vmessLink)!;
    const back = vmessCodec.parseLink(vmessCodec.emitLink(p)!)!;
    expect(back).toMatchObject({ server: "9.9.9.9", port: 443, uuid: "uuid-1" });
  });
});
```

- [ ] **Step 2: Run test to verify it fails** — `pnpm test test/codecs/vmess.test.ts` → FAIL (module not found).

- [ ] **Step 3: Implement `src/codecs/vmess.ts`** — `vmessCodec: Codec` per mapping above. `parseLink` returns `null` on malformed/non-vmess. Normalize transport: `tcp` → no `transport` field (undefined), `ws`/`grpc`/`h2` → `{ type, ... }`. `emitLink` builds the json with `ps=name, add=server, port=String(port), id=uuid, aid=String(alterId??0), scy=cipher??'auto', ...` and base64-encodes.

- [ ] **Step 4: Register** in `src/codecs/index.ts`.

- [ ] **Step 5: Run test to verify it passes** — `pnpm test test/codecs/vmess.test.ts` → PASS.

- [ ] **Step 6: Commit**

```bash
git add src/codecs/vmess.ts src/codecs/index.ts test/codecs/vmess.test.ts
git commit -m "feat(codec): vmess codec"
```

---

### Task 5: Codec — vless (+ reality)

**Files:**
- Create: `src/codecs/vless.ts`
- Modify: `src/codecs/index.ts`
- Test: `test/codecs/vless.test.ts`

**Interfaces:**
- Consumes: `Codec`, `VlessProxy`, `Proxy`, `TlsOptions`.
- Produces: `export const vlessCodec: Codec` (protocol `'vless'`).
- Field mapping (pinned):
  - link: `vless://uuid@server:port?params#name`. Query keys: `flow`, `security` (`tls`|`reality`|`none`), `sni`, `fp` (fingerprint), `pbk` (reality public key), `sid` (reality short id), `alpn`, `type` (transport: `ws`|`grpc`|`h2`|`tcp`), `path`, `host`, `serviceName`.
  - clash: `{ name, type: 'vless', server, port, uuid, flow?, tls?: true, servername: sni, network: type, 'client-fingerprint': fp, 'reality-opts'?: { 'public-key': pbk, 'short-id': sid }, 'ws-opts'?: {...} }`.
  - singbox: `{ type: 'vless', tag, server, server_port, uuid, flow?, tls?: { enabled: true, server_name: sni, utls?: { enabled: true, fingerprint: fp }, reality?: { enabled: true, public_key: pbk, short_id: sid } }, transport? }`.
  - `credentialKey`: `${uuid}`.
  - `emitLink`: build `vless://` with URLSearchParams from tls/transport/reality so reality/flow survive round-trip.

- [ ] **Step 1: Write the failing test** — `test/codecs/vless.test.ts`

```ts
import { describe, it, expect } from "vitest";
import { vlessCodec } from "../../src/codecs/vless";

const realityLink = "vless://uuid-x@1.1.1.1:443?flow=xtls-rprx-vision&security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&sid=abcd&type=tcp#JP";

describe("vless codec", () => {
  it("parses reality link with flow", () => {
    const p = vlessCodec.parseLink(realityLink)!;
    expect(p).toMatchObject({ protocol: "vless", server: "1.1.1.1", port: 443, uuid: "uuid-x", flow: "xtls-rprx-vision", name: "JP" });
    expect((p as any).tls).toMatchObject({ sni: "www.apple.com", fingerprint: "chrome", reality: { publicKey: "PUBKEY", shortId: "abcd" } });
  });
  it("emits clash with reality-opts", () => {
    const p = vlessCodec.parseLink(realityLink)!;
    expect(vlessCodec.emitClash(p)).toMatchObject({ type: "vless", uuid: "uuid-x", "client-fingerprint": "chrome", "reality-opts": { "public-key": "PUBKEY", "short-id": "abcd" }, servername: "www.apple.com" });
  });
  it("emits singbox with reality", () => {
    const p = vlessCodec.parseLink(realityLink)!;
    expect(vlessCodec.emitSingbox(p)).toMatchObject({ type: "vless", uuid: "uuid-x", tls: { enabled: true, server_name: "www.apple.com", reality: { enabled: true, public_key: "PUBKEY", short_id: "abcd" } } });
  });
  it("round-trips reality fields", () => {
    const p = vlessCodec.parseLink(realityLink)!;
    const back = vlessCodec.parseLink(vlessCodec.emitLink(p)!)!;
    expect((back as any).tls.reality).toMatchObject({ publicKey: "PUBKEY", shortId: "abcd" });
    expect(back.flow).toBe("xtls-rprx-vision");
  });
});
```

- [ ] **Step 2: Run test to verify it fails** — `pnpm test test/codecs/vless.test.ts` → FAIL.

- [ ] **Step 3: Implement `src/codecs/vless.ts`** — parse `URL`, read query params, assemble `TlsOptions`/`TransportOptions`, map to/from clash (`reality-opts`, `client-fingerprint`, `servername`) and sing-box (`tls.utls`, `tls.reality`). `emitLink` uses `URL` + `URLSearchParams`. Return `null` on non-vless/malformed.

- [ ] **Step 4: Register** in `src/codecs/index.ts`.

- [ ] **Step 5: Run test to verify it passes** — `pnpm test test/codecs/vless.test.ts` → PASS.

- [ ] **Step 6: Commit**

```bash
git add src/codecs/vless.ts src/codecs/index.ts test/codecs/vless.test.ts
git commit -m "feat(codec): vless codec with reality/transport"
```

---

### Task 6: Codecs — trojan, hysteria2, tuic

**Files:**
- Create: `src/codecs/trojan.ts`
- Create: `src/codecs/hysteria2.ts`
- Create: `src/codecs/tuic.ts`
- Modify: `src/codecs/index.ts`
- Test: `test/codecs/trojan.test.ts`
- Test: `test/codecs/hysteria2.test.ts`
- Test: `test/codecs/tuic.test.ts`

**Interfaces:**
- Consumes: `Codec`, `TrojanProxy`, `Hysteria2Proxy`, `TuicProxy`, `Proxy`.
- Produces: `trojanCodec`, `hysteria2Codec`, `tuicCodec: Codec`.
- Field mapping (pinned):
  - **trojan** link: `trojan://password@server:port?sni=&type=&path=&host=#name`. clash: `{ name, type: 'trojan', server, port, password, sni, skip-cert-verify? }`. singbox: `{ type: 'trojan', tag, server, server_port, password, tls: { enabled: true, server_name: sni, insecure? } }`. `credentialKey`: `${password}`.
  - **hysteria2** link: `hy2://password@server:port?insecure=1&obfs=salamander&obfs-password=&sni=#name` (also accept `hysteria2://`). clash: `{ name, type: 'hysteria2', server, port, password, obfs?, 'obfs-password'?, sni, 'skip-cert-verify'? }`. singbox: `{ type: 'hysteria2', tag, server, server_port, password, obfs?, tls: { enabled: true, server_name: sni, insecure? } }`. `credentialKey`: `${password}`.
  - **tuic** link: `tuic://uuid:password@server:port?congestion_control=&udp_relay_mode=&sni=&alpn=#name`. clash: `{ name, type: 'tuic', server, port, uuid, password, congestion-controller?, udp-relay-mode?, sni, alpn? }`. singbox: `{ type: 'tuic', tag, server, server_port, uuid, password, congestion_control?, udp_relay_mode?, tls: { enabled: true, server_name: sni, alpn? } }`. `credentialKey`: `${uuid}:${password}`.

- [ ] **Step 1: Write failing tests** (one file each; pattern identical to Task 5): parse link → assert core fields; emitClash → assert mapped keys; emitSingbox → assert mapped keys; round-trip link. For hysteria2 include `insecure=1` and `obfs=salamander`; for tuic include `congestion_control=bbr`.

- [ ] **Step 2: Run tests to verify they fail** — `pnpm test test/codecs/` → the three new files FAIL (module not found).

- [ ] **Step 3: Implement the three codec files** per mapping. Return `null` on protocol mismatch/malformed.

- [ ] **Step 4: Register** all three in `src/codecs/index.ts`.

- [ ] **Step 5: Run tests to verify they pass** — `pnpm test test/codecs/trojan.test.ts test/codecs/hysteria2.test.ts test/codecs/tuic.test.ts` → PASS.

- [ ] **Step 6: Commit**

```bash
git add src/codecs/trojan.ts src/codecs/hysteria2.ts src/codecs/tuic.ts src/codecs/index.ts test/codecs
git commit -m "feat(codec): trojan, hysteria2, tuic codecs"
```

---

### Task 7: Codec — extension contract check (link parser dispatch)

**Files:**
- Create: `src/codecs/from-link.ts`
- Test: `test/codecs/from-link.test.ts`

**Interfaces:**
- Consumes: `allCodecs()`, `Proxy`.
- Produces: `function parseShareLink(line: string): Proxy | null` — strips whitespace, detects scheme (`ss://`→ss, `vmess://`→vmess, `vless://`→vless, `trojan://`→trojan, `hy2://`/`hysteria2://`→hysteria2, `tuic://`→tuic), delegates to that codec's `parseLink`. Returns `null` if unknown scheme or any codec returns `null`.

- [ ] **Step 1: Write the failing test** — `test/codecs/from-link.test.ts`

```ts
import { describe, it, expect } from "vitest";
import "../codecs"; // ensure registrations loaded
import { parseShareLink } from "../../src/codecs/from-link";

describe("parseShareLink dispatch", () => {
  it("routes a trojan link to the trojan codec", () => {
    const p = parseShareLink("trojan://pw@1.2.3.4:443?sni=x.com#T");
    expect(p).toMatchObject({ protocol: "trojan", server: "1.2.3.4", password: "pw" });
  });
  it("returns null for unknown scheme", () => {
    expect(parseShareLink("foo://bar")).toBeNull();
  });
  it("returns null for blank", () => {
    expect(parseShareLink("   ")).toBeNull();
  });
});
```

- [ ] **Step 2: Run test to verify it fails** — `pnpm test test/codecs/from-link.test.ts` → FAIL.

- [ ] **Step 3: Implement `src/codecs/from-link.ts`** — a `SCHEME_CODEC: Record<string, ProtocolId>` map + dispatch, trimming input. `import './index'` assumed already side-effect-registered by caller; to be safe, `from-link.ts` imports `./index` so registrations are guaranteed.

- [ ] **Step 4: Run test to verify it passes** — PASS.

- [ ] **Step 5: Commit**

```bash
git add src/codecs/from-link.ts test/codecs/from-link.test.ts
git commit -m "feat(codecs): scheme-dispatched share link parser"
```

---

### Task 8: Lib utilities — base64, ssrf, fetch, errors, warnings, UA→target

**Files:**
- Create: `src/lib/util.ts` (base64 flexible decode/encode, url-name decode)
- Create: `src/lib/ssrf.ts`
- Create: `src/lib/fetch.ts`
- Create: `src/lib/errors.ts`
- Create: `src/lib/target.ts`
- Create: `src/lib/warn.ts`
- Test: `test/lib/util.test.ts`
- Test: `test/lib/ssrf.test.ts`
- Test: `test/lib/target.test.ts`

**Interfaces:**
- Consumes: `TlsOptions` etc not needed.
- Produces:
  - `util.ts`: `decodeBase64Flexible(s: string): string | null` (strip whitespace/newlines, fix padding, atob/Buffer decode; return null on failure). `encodeBase64(s: string): string`.
  - `ssrf.ts`: `isBlockedUrl(rawUrl: string): boolean` — true if not `https:`, or host is a private/loopback/link-local/metadata literal (`127.x`, `10.x`, `192.168.x`, `172.16-31.x`, `169.254.x`, `::1`, `fc00::/7`, `fe80::/10`, `0.0.0.0`), or hostname in `{localhost, metadata.google.internal}`. (DNS-rebind is out of scope for v1; documented in Review Focus as blocked-literal only.)
  - `fetch.ts`: `async function safeFetch(url: string, signal?: AbortSignal): Promise<Response>` — throws `SourceError` if `isBlockedUrl`; enforces 5 MB body cap (stream count) and 15s timeout; throws `SourceError` on non-2xx.
  - `errors.ts`: `class SourceError extends Error { code: string }`; `class HttpError extends Error { status: number; body: unknown }`.
  - `target.ts`: `function resolveTarget(rawTarget: string | null, userAgent: string | null): 'clash' | 'singbox'` — if raw is `clash`/`singbox` return it; if raw is `auto` or null-with-UA, map UA (`/clash|mihomo|verge/i`→clash; `/sing-box|singbox|SFA|SFI|SFM|SFT/i`→singbox); otherwise throw `HttpError(400, ...)` — **no default fallback**. (If `rawTarget` is explicitly `clash`/`singbox`, UA is ignored.)
  - `warn.ts`: `class Warnings { list: Warning[]; add(code: string, message: string, source?: string): void; count(): number; headerValue(): string }` — serializes to `code=count;...`.

- [ ] **Step 1: Write failing tests** — `test/lib/util.test.ts` (base64 unpadded + whitespace decodes), `test/lib/ssrf.test.ts` (blocked literals + allowed public https), `test/lib/target.test.ts` (explicit target, auto+UA match, auto+unknown UA throws).

```ts
// target.test.ts excerpt
import { resolveTarget } from "../../src/lib/target";
it("explicit target wins", () => expect(resolveTarget("singbox", "clash/1")).toBe("singbox"));
it("auto maps clash UA", () => expect(resolveTarget("auto", "clash-verge/1")).toBe("clash"));
it("auto maps singbox UA", () => expect(resolveTarget("auto", "sing-box 1.9")).toBe("singbox"));
it("auto unknown UA throws", () => expect(() => resolveTarget("auto", "curl/8")).toThrow());
```

- [ ] **Step 2: Run tests to verify they fail** — `pnpm test test/lib/` → FAIL.

- [ ] **Step 3: Implement** all six `src/lib/*.ts` files per interfaces. `safeFetch` uses `AbortSignal.timeout` combined with caller signal; counts bytes via `response.body.getReader()` and aborts past 5 MB.

- [ ] **Step 4: Run tests to verify they pass** — `pnpm test test/lib/` → PASS.

- [ ] **Step 5: Commit**

```bash
git add src/lib test/lib
git commit -m "feat(lib): base64, ssrf guard, safeFetch, target resolution, warnings"
```

---

### Task 9: Format sniffer + link-list & base64 parsers

**Files:**
- Create: `src/formats/sniff.ts`
- Create: `src/formats/link-list.ts`
- Create: `src/formats/base64-list.ts`
- Test: `test/formats/sniff.test.ts`

**Interfaces:**
- Consumes: `parseShareLink` (Task 7).
- Produces:
  - `type FormatKind = 'clash-yaml' | 'singbox-json' | 'base64-list' | 'link-list'`
  - `function sniffFormat(body: string): FormatKind` — trimmed body starts with `{` and parses to JSON with `outbounds`→`singbox-json`; starts with a `proxy`/`rules`/`proxies` YAML key (or contains `\nproxies:`)→`clash-yaml`; every non-empty line starts with a known scheme→`link-list`; else if base64-decodable and decoded lines contain schemes→`base64-list`; else default `link-list`.
  - `function parseLinkList(body: string): Proxy[]` — one link per line, via `parseShareLink`, drops nulls.
  - `function parseBase64List(body: string): Proxy[]` — `decodeBase64Flexible` then `parseLinkList`.

- [ ] **Step 1: Write the failing test** — `test/formats/sniff.test.ts` — sniff each of the 4 kinds + parse link-list (2 links) + parse base64 (base64 of 2 links, unpadded).

- [ ] **Step 2: Run test to verify it fails** — `pnpm test test/formats/sniff.test.ts` → FAIL.

- [ ] **Step 3: Implement** `sniff.ts`, `link-list.ts`, `base64-list.ts`. `sniffFormat` must not throw on garbage.

- [ ] **Step 4: Run test to verify it passes** — PASS.

- [ ] **Step 5: Commit**

```bash
git add src/formats test/formats/sniff.test.ts
git commit -m "feat(formats): sniffer + link-list/base64 parsers"
```

---

### Task 10: Format — clash-yaml parse/emit

**Files:**
- Create: `src/formats/clash-yaml.ts`
- Test: `test/formats/clash-yaml.test.ts`

**Interfaces:**
- Consumes: `js-yaml`, `allCodecs()`/`getCodec`, `Profile`, `Proxy`.
- Produces:
  - `function parseClashYaml(body: string): Proxy[]` — `yaml.load`, read `proxies` array, for each entry pick codec by clash `type` (`ss`→ss, `vmess`→vmess, `vless`→vless, `trojan`→trojan, `hysteria2`→hysteria2, `tuic`→tuic), call `codec.parseClash(entry)`, collect non-null.
  - `function emitClashYaml(proxies: Proxy[], templateName?: string): string` — build `{ proxies: proxies.map(p=>codec.emitClash(p)), 'proxy-groups': [...], rules: [...] }` from the hardcoded skeleton (Task 12), `yaml.dump` with `lineWidth: -1`, `noRefs: true`.

- [ ] **Step 1: Write the failing test** — parse a 2-proxy clash yaml (ss + vmess), assert `Proxy[]`; emit from a `Proxy[]` and re-parse → same count and a `proxy-groups` with all names + `rules` present.

- [ ] **Step 2: Run test to verify it fails** — `pnpm test test/formats/clash-yaml.test.ts` → FAIL.

- [ ] **Step 3: Implement `clash-yaml.ts`** — type→codec map; use `yaml.dump(..., { lineWidth: -1, noRefs: true })`. Import `clashSkeleton(proxies)` from `src/formats/skeleton.ts` (Task 12) — for now inline a minimal skeleton ({ proxies, 'proxy-groups':[{name:'PROXY',type:'select',proxies:[...names]},'DIRECT','REJECT'], rules:['MATCH,PROXY'] }) and refactor to skeleton in Task 12.

- [ ] **Step 4: Run test to verify it passes** — PASS.

- [ ] **Step 5: Commit**

```bash
git add src/formats/clash-yaml.ts test/formats/clash-yaml.test.ts
git commit -m "feat(format): clash yaml parse/emit"
```

---

### Task 11: Format — sing-box json parse/emit

**Files:**
- Create: `src/formats/singbox-json.ts`
- Test: `test/formats/singbox-json.test.ts`

**Interfaces:**
- Consumes: `getCodec`, `allCodecs`, `Proxy`.
- Produces:
  - `function parseSingboxJson(body: string): Proxy[]` — parse JSON, read `outbounds` array, skip `{type:'direct'|'block'|'dns'|'selector'|'urltest'}`, pick codec by sing-box `type` (`shadowsocks`→ss, `vmess`→vmess, `vless`→vless, `trojan`→trojan, `hysteria2`→hysteria2, `tuic`→tuic), call `parseSingbox`.
  - `function emitSingboxJson(proxies: Proxy[], templateName?: string): string` — `{ outbounds: [...proxyOutbounds, ...skeletonSelectors], route: { rules:[{outbound:'proxy', ...}], final:'proxy' } }`, `JSON.stringify(obj, null, 2)`.

- [ ] **Step 1: Write the failing test** — parse a 2-outbound sing-box json; emit and re-parse → same count + a `selector` outbound listing all tags + `route.final`.

- [ ] **Step 2: Run test to verify it fails** — `pnpm test test/formats/singbox-json.test.ts` → FAIL.

- [ ] **Step 3: Implement `singbox-json.ts`** with the type map and skeleton selector (`{ type:'selector', tag:'proxy', outbounds:[...tags] }`, plus `direct` outbound, `route.final='proxy'`).

- [ ] **Step 4: Run test to verify it passes** — PASS.

- [ ] **Step 5: Commit**

```bash
git add src/formats/singbox-json.ts test/formats/singbox-json.test.ts
git commit -m "feat(format): sing-box json parse/emit"
```

---

### Task 12: Skeleton/template (hardcoded, preset-name only)

**Files:**
- Create: `src/formats/skeleton.ts`
- Test: `test/formats/skeleton.test.ts`

**Interfaces:**
- Consumes: `Proxy`.
- Produces:
  - `type TemplateName = 'minimal'` (v1 preset set)
  - `function getClashSkeleton(names: string[], template?: string): { 'proxy-groups': unknown[]; rules: unknown[] }` — minimal: one `select` group `PROXY` containing all names + `DIRECT`/`REJECT`, `rules: ['MATCH,PROXY']`. Unknown template name → throw `HttpError(400, unknown template)`.
  - `function getSingboxSkeleton(tags: string[], template?: string): { outbounds: unknown[]; route: unknown }` — `{ type:'selector', tag:'proxy', outbounds:[...tags,'direct'] }`, `{ type:'direct', tag:'direct' }`, `route: { final:'proxy' }`.

- [ ] **Step 1: Write failing test** — assert skeleton includes all names/tags and rejects unknown template.

- [ ] **Step 2: Run to verify fail.** `pnpm test test/formats/skeleton.test.ts`.

- [ ] **Step 3: Implement `skeleton.ts`**; then refactor Task 10/11 `emit*` functions to call these (delete the inline skeleton). 

- [ ] **Step 4: Run** `pnpm test test/formats/` → all PASS (includes refactored clash/singbox).

- [ ] **Step 5: Commit**

```bash
git add src/formats/skeleton.ts src/formats/clash-yaml.ts src/formats/singbox-json.ts test/formats
git commit -m "feat(formats): hardcoded template skeletons, wire into emitters"
```

---

### Task 13: Pipeline — fetch → parse → dedupe → emit (pure orchestration)

**Files:**
- Create: `src/pipeline/convert.ts`
- Test: `test/pipeline/convert.test.ts`

**Interfaces:**
- Consumes: `safeFetch`, `sniffFormat`, `parseLinkList`, `parseBase64List`, `parseClashYaml`, `parseSingboxJson`, `emitClashYaml`, `emitSingboxJson`, `Warnings`, `getCodec`, `HttpError`, `resolveTarget`.
- Produces:
  - `function dedupeProxies(proxies: Proxy[], warnings: Warnings): Proxy[]` — key = `getCodec(p.protocol).credentialKey(p)` prefixed with `${protocol}|${server}|${port}|`. First occurrence wins; duplicates counted to warnings (`code='duplicate'`). Name collisions (distinct key, same `name`) → rename later ones to `${name} (${n})` with warning `code='name-collision'`.
  - `async function buildProfile(sources: SourceInput[], warnings: Warnings): Promise<Proxy[]>` — for each source: resolve body (share link → `parseShareLink`; URL → `safeFetch` → `sniffFormat` → appropriate parser). On per-source error, `warnings.add('source-failed', err.message, source)` and continue. Flatten + `dedupeProxies`. If result empty and ≥1 source failed → throw `HttpError(502)`.
  - `async function convert(req: { sources: SourceInput[]; target: 'clash' | 'singbox'; template?: string }, warnings: Warnings): Promise<{ body: string; contentType: string }>` — build profile, call matching emitter.
  - `type SourceInput = { kind: 'link' | 'url'; value: string }`.

- [ ] **Step 1: Write the failing test** — feed two link sources with one duplicate; assert dedupe to 1 + warning count; feed one bad URL + one good link → 1 proxy + warning; feed all-bad → throws; feed two sources same name different uuid → disambiguated names.

- [ ] **Step 2: Run to verify fail** — `pnpm test test/pipeline/convert.test.ts`.

- [ ] **Step 3: Implement** `convert.ts` per interfaces (URL source: `safeFetch`; link source: `parseShareLink`).

- [ ] **Step 4: Run to verify pass** — PASS.

- [ ] **Step 5: Commit**

```bash
git add src/pipeline test/pipeline
git commit -m "feat(pipeline): convert orchestration with dedupe and tolerance"
```

---

### Task 14: API — Hono `GET /sub`, error handling, cache, entry

**Files:**
- Create: `src/api/sub.ts`
- Create: `src/api/errors.ts` (error→JSON response mapper)
- Create: `src/index.ts` (Hono app, route mount, Cache API wrapper)
- Test: `test/api/sub.test.ts`

**Interfaces:**
- Consumes: `buildProfile`/`convert`, `resolveTarget`, `Warnings`, `HttpError`, `SourceError`.
- Produces:
  - `function parseSources(query: URLSearchParams): SourceInput[]` — all `url` params → `{kind:'url', value}`; also support `link` params → `{kind:'link', value}` (share link may be passed directly, documented as optional). Throws `HttpError(400)` if none.
  - `function handleSub(url: URL, userAgent: string | null): Promise<Response>` — parse `target` (query) + UA via `resolveTarget`, `template` (query, optional), `parseSources`, run `convert`, set `Content-Type` + `X-Convert-Warnings`, apply Cache API by request URL.
  - `app` in `src/index.ts`: `new Hono().get('/sub', async (c) => handleSub(new URL(c.req.url), c.req.header('user-agent') ?? null))`; on `HttpError` → JSON `{ error: { code, message, sources } }` with its `status`; catch-all → 500 JSON.

- [ ] **Step 1: Write the failing test** — `test/api/sub.test.ts` using `app.request("http://x/sub?target=clash&link=ss://...")` → 200, body parses as YAML with 1 proxy; missing sources → 400 JSON; `target=auto` + unknown UA → 400 JSON; two `url` params hitting a mocked `globalThis.fetch` returning clash yaml → 200 + node merged.

- [ ] **Step 2: Run to verify fail** — `pnpm test test/api/sub.test.ts`.

- [ ] **Step 3: Implement** `sub.ts`, `errors.ts`, `index.ts`. Cache: `caches.default` — build a `Request` from the URL (excluding UA-dependent `target=auto`), `cache.match` → return after re-adding `X-Convert-Warnings`? (v1: match only exact-URL + explicit-target requests; `target=auto` bypasses cache). `response` clone before `cache.put` (`ctx.waitUntil` via `AppContext` or just await).

- [ ] **Step 4: Run to verify pass** — PASS.

- [ ] **Step 5: Typecheck** — `pnpm typecheck` → exit 0.

- [ ] **Step 6: Commit**

```bash
git add src/api src/index.ts test/api
git commit -m "feat(api): GET /sub with target resolution, warnings, cache"
```

---

### Task 15: End-to-end smoke via `wrangler dev`

**Files:**
- Create: `test/e2e/smoke.test.ts` (optional Worker-pool test using `exports.default.fetch`)
- Modify: `package.json` (add `"test:e2e"` if separate)

**Interfaces:**
- Consumes: the mounted `app` from `src/index.ts`.

- [ ] **Step 1: Write the smoke test** — via `exports.default.fetch("https://x/sub?target=singbox&link=trojan://pw@1.2.3.4:443#T")` assert 200 + body is JSON with an `outbounds` array of length ≥1; assert `X-Convert-Warnings` header exists (may be empty).

- [ ] **Step 2: Run to verify fail** — `pnpm test test/e2e/smoke.test.ts` (fails only if wiring broken).

- [ ] **Step 3: Fix wiring** if needed; assert `pnpm typecheck` + full `pnpm test` green.

- [ ] **Step 4: Manual smoke** — `pnpm dev` then `curl "http://localhost:8787/sub?target=clash&link=ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK"` → shows clash yaml. `curl -H "User-Agent: sing-box 1.9" "http://localhost:8787/sub?target=auto&link=..."` → shows singbox json.

- [ ] **Step 5: Commit**

```bash
git add test/e2e
git commit -m "test(e2e): smoke the /sub endpoint"
```

---

## Self-Review

**1. Spec coverage**
- Q1/自研+对齐 → Tasks 1–15 (pure TS core). ✅
- Q2 IR=节点列表 → Task 1 `Profile{proxies}` + Task 12 template layer. ✅
- Q3 输入两源+订阅体嗅探 → Tasks 7/9/13 (sniff 4 kinds) ; no inline base64/yaml param. ✅
- Q4 targets clash+singbox → Tasks 10/11. ✅
- Q5 多源合并/去重/重名 → Task 13 `dedupeProxies`. ✅
- Q6 六协议 → Tasks 3–6. ✅
- Q7 Hono+wrangler+KV→ **overridden**: no KV; Tasks 0/14. ✅
- Q8 无 token+SSRF+缓存 → Tasks 8 (ssrf) / 14 (cache). ✅
- Q9 判别联合 → Task 1. ✅
- Q10 格式/协议正交 + codec-per-protocol 注册表 → Tasks 2, 7, 10, 11. ✅
- Q11 `?url=A&url=B&target=` → Task 14 `parseSources`. ✅
- Q12 骨架起步+template 预留 → Task 12. ✅
- Q13 部分成功/部分失败 + X-Convert-Warnings → Tasks 8/13/14. ✅
- Q14 纯正文+Content-Type+auto(无时间戳) → Tasks 8/14. ✅
- Q16 降级映射+字段告警 → malformed-field→null codec returns; warning where relevant (Task 13 source-failed; field-level downgrade noted in codecs return null). ✅
- Q17 去重键规范化 credentialKey → Task 2 + per-codec `credentialKey`. ✅
- Q19 单测+vitest+e2e → tests throughout; Task 15 smoke. ✅
- Q20 项目结构 + GLOSSARY + ADR → Task 0 + `src/{model,codecs,formats,api,pipeline,lib}`. ✅ (Note: plan uses `src/pipeline/` and `src/formats/` split slightly finer than the Q20 sketch — same intent.)
- Q21 纯 REST 无 web → Task 14 (only `/sub`), no HTML. ✅
- Q22 auto UA 无兜底 → Task 8 `resolveTarget` throws. ✅
- Q23 零持久化 → only Cache API (Task 14); no KV/D1/DO. ✅
- Q24 状态码 + JSON error body → Task 14 `errors.ts`. ✅

**2. Step scan** — every step names a file + either a test assertion, an exact signature/field mapping, or a runnable command. No "TBD"/"handle edge cases". ✅

**3. Type consistency** — `Codec` (Task 2) methods used identically in Tasks 3–6, 10–11, 13; `SourceInput` defined in Task 13, used in Task 14; `resolveTarget`/`HttpError`/`Warnings` defined in Task 8, used in 13/14; `sniffFormat`/`parseShareLink` defined 7/9, used 13. ✅

**4. Review Focus tests present** — base64 padding/whitespace → Task 8 `util.test`; vless reality fidelity → Task 5 round-trip; duplicate/conflict merge → Task 13; auto unknown UA → Task 8 `target.test`; SSRF literals → Task 8 `ssrf.test`; partial failure → Task 13. ✅

**5. Proportion** — test bodies and field-mapping pins only; no full implementation transcripts. ✅
