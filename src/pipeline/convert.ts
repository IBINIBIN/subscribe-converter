import type { Proxy } from "../model/proxy";
import { getCodec } from "../codecs";
import { parseShareLink } from "../codecs/from-link";
import { sniffFormat } from "../formats/sniff";
import { parseLinkList } from "../formats/link-list";
import { parseBase64List } from "../formats/base64-list";
import { parseClashYaml, emitClashYaml } from "../formats/clash-yaml";
import { parseSingboxJson, emitSingboxJson } from "../formats/singbox-json";
import { safeFetch } from "../lib/fetch";
import { HttpError } from "../lib/errors";
import type { Warnings } from "../lib/warn";

export type SourceInput = { kind: "link" | "url"; value: string };
export type ConvertTarget = "clash" | "singbox";

function dedupeKey(p: Proxy): string {
  const cred = getCodec(p.protocol)?.credentialKey(p) ?? "";
  return `${p.protocol}|${p.server}|${p.port}|${cred}`;
}

/**
 * Collapse duplicates by `(protocol, server, port, credential)` — first occurrence
 * wins, duplicates recorded as `duplicate` warnings — and disambiguate distinct
 * proxies that share a `name` (later ones renamed `${name} (${n})`, `name-collision`).
 * Order-stable.
 */
export function dedupeProxies(proxies: Proxy[], warnings: Warnings): Proxy[] {
  const seenKeys = new Set<string>();
  const seenNames = new Set<string>();
  const out: Proxy[] = [];
  for (const p of proxies) {
    const key = dedupeKey(p);
    if (seenKeys.has(key)) {
      warnings.add("duplicate", `duplicate proxy dropped: ${p.name}`);
      continue;
    }
    seenKeys.add(key);
    if (seenNames.has(p.name)) {
      let n = 2;
      while (seenNames.has(`${p.name} (${n})`)) n++;
      const renamed = `${p.name} (${n})`;
      warnings.add("name-collision", `name collision: ${p.name} -> ${renamed}`);
      seenNames.add(renamed);
      out.push({ ...p, name: renamed });
    } else {
      seenNames.add(p.name);
      out.push(p);
    }
  }
  return out;
}

function parseUrlBody(body: string, warnings: Warnings): Proxy[] {
  switch (sniffFormat(body)) {
    case "singbox-json":
      return parseSingboxJson(body, warnings);
    case "clash-yaml":
      return parseClashYaml(body, warnings);
    case "base64-list":
      return parseBase64List(body);
    case "link-list":
      return parseLinkList(body);
  }
}

/**
 * Resolve every source into proxies with per-source tolerance: a failing source
 * records a `source-failed` warning and is skipped. Proxies are flattened and
 * deduped. If nothing survives and at least one source failed, throw HttpError(502).
 */
export async function buildProfile(sources: SourceInput[], warnings: Warnings): Promise<Proxy[]> {
  const all: Proxy[] = [];
  let failures = 0;
  for (const source of sources) {
    try {
      if (source.kind === "link") {
        const p = parseShareLink(source.value);
        if (!p) throw new Error("unparseable share link");
        all.push(p);
      } else {
        const res = await safeFetch(source.value);
        all.push(...parseUrlBody(await res.text(), warnings));
      }
    } catch (e) {
      failures++;
      warnings.add("source-failed", e instanceof Error ? e.message : String(e), source.value);
    }
  }
  const deduped = dedupeProxies(all, warnings);
  if (deduped.length === 0 && failures > 0) {
    throw new HttpError(502, "all sources failed");
  }
  return deduped;
}

/** Build the profile and emit the requested target config. */
export async function convert(
  req: { sources: SourceInput[]; target: ConvertTarget; template?: string },
  warnings: Warnings,
): Promise<{ body: string; contentType: string }> {
  const proxies = await buildProfile(req.sources, warnings);
  if (req.target === "clash") {
    return { body: emitClashYaml(proxies, req.template), contentType: "text/yaml" };
  }
  return { body: emitSingboxJson(proxies, req.template), contentType: "application/json" };
}
