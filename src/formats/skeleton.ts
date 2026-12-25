import { HttpError } from "../lib/errors";

/** Built-in config skeleton preset names. v1 ships a single preset. */
export type TemplateName = "minimal";

const DEFAULT_TEMPLATE: TemplateName = "minimal";

/** Resolve a caller-supplied template name to a known preset; absent → minimal, unknown → 400. */
function resolveTemplate(template?: string): TemplateName {
  if (template === undefined) return DEFAULT_TEMPLATE;
  if (template === "minimal") return template;
  throw new HttpError(400, `unknown template: ${template}`);
}

export interface ClashSkeleton {
  "proxy-groups": unknown[];
  rules: unknown[];
}

/**
 * Hardcoded Clash/Mihomo config skeleton for the `minimal` preset:
 * one `select` group `PROXY` listing every proxy name plus DIRECT/REJECT,
 * and a catch-all `MATCH,PROXY` rule.
 */
export function getClashSkeleton(names: string[], template?: string): ClashSkeleton {
  resolveTemplate(template);
  return {
    "proxy-groups": [
      {
        name: "PROXY",
        type: "select",
        proxies: [...names, "DIRECT", "REJECT"],
      },
    ],
    rules: ["MATCH,PROXY"],
  };
}

export interface SingboxSkeleton {
  outbounds: unknown[];
  route: unknown;
}

/**
 * Hardcoded sing-box config skeleton for the `minimal` preset:
 * a `selector` outbound `proxy` listing every proxy tag plus `direct`,
 * a `direct` outbound, and a route that sends private IPs direct, final `proxy`.
 */
export function getSingboxSkeleton(tags: string[], template?: string): SingboxSkeleton {
  resolveTemplate(template);
  return {
    outbounds: [
      { type: "selector", tag: "proxy", outbounds: [...tags, "direct"] },
      { type: "direct", tag: "direct" },
    ],
    route: {
      rules: [{ ip_is_private: true, outbound: "direct" }],
      final: "proxy",
    },
  };
}
