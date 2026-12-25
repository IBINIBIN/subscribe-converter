import type { Proxy } from "../model/proxy";
import { decodeBase64Flexible } from "../lib/util";
import { parseLinkList } from "./link-list";

export function parseBase64List(body: string): Proxy[] {
  const decoded = decodeBase64Flexible(body);
  if (decoded === null) return [];
  return parseLinkList(decoded);
}
