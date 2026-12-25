import type { Proxy } from "./proxy";

export interface Warning {
  code: string;
  message: string;
  source?: string;
}

export interface Profile {
  proxies: Proxy[];
  warnings: Warning[];
}
