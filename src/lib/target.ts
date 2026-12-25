import { HttpError } from "./errors";

export type Target = "clash" | "singbox";

const CLASH_UA = /clash|mihomo|verge/i;
const SINGBOX_UA = /sing-box|singbox|SFA|SFI|SFM|SFT/i;

/** Resolve the output target; `auto`/null maps from the UA and never defaults (ADR-0004). */
export function resolveTarget(rawTarget: string | null, userAgent: string | null): Target {
  if (rawTarget === "clash" || rawTarget === "singbox") return rawTarget;

  if (rawTarget === "auto" || rawTarget === null) {
    const ua = (userAgent ?? "").trim();
    if (ua) {
      if (CLASH_UA.test(ua)) return "clash";
      if (SINGBOX_UA.test(ua)) return "singbox";
    }
    throw new HttpError(400, "cannot resolve target from User-Agent; specify target=clash or target=singbox");
  }

  throw new HttpError(400, `unknown target: ${rawTarget}`);
}
