import type { Proxy, ProtocolId } from "../model/proxy";

export interface LinkCodec {
  parseLink(text: string): Proxy | null;
  emitLink(p: Proxy): string | null;
}

export interface ClashCodec {
  parseClash(obj: unknown): Proxy | null;
  emitClash(p: Proxy): Record<string, unknown> | null;
}

export interface SingboxCodec {
  parseSingbox(obj: unknown): Proxy | null;
  emitSingbox(p: Proxy): Record<string, unknown> | null;
}

export interface Codec extends LinkCodec, ClashCodec, SingboxCodec {
  protocol: ProtocolId;
  credentialKey(p: Proxy): string;
}
