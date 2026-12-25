import type { Proxy } from "../model/proxy";
import { parseShareLink } from "../codecs/from-link";

export function parseLinkList(body: string): Proxy[] {
  const out: Proxy[] = [];
  for (const line of body.split(/\r?\n/)) {
    const proxy = parseShareLink(line);
    if (proxy) out.push(proxy);
  }
  return out;
}
