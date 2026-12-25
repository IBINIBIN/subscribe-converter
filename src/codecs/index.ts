import type { ProtocolId } from "../model/proxy";
import type { Codec } from "./types";

export type { Codec, LinkCodec, ClashCodec, SingboxCodec } from "./types";

export const registry: Map<ProtocolId, Codec> = new Map();

export function registerCodec(c: Codec): void {
  registry.set(c.protocol, c);
}

export function getCodec(p: ProtocolId): Codec | undefined {
  return registry.get(p);
}

export function allCodecs(): Codec[] {
  return [...registry.values()];
}

import { ssCodec } from "./ss";
registerCodec(ssCodec);

import { vmessCodec } from "./vmess";
registerCodec(vmessCodec);

import { vlessCodec } from "./vless";
registerCodec(vlessCodec);

import { trojanCodec } from "./trojan";
registerCodec(trojanCodec);

import { hysteria2Codec } from "./hysteria2";
registerCodec(hysteria2Codec);

import { tuicCodec } from "./tuic";
registerCodec(tuicCodec);
