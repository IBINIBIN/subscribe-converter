export type ProtocolId = "ss" | "vmess" | "vless" | "trojan" | "hysteria2" | "tuic";

export interface TlsOptions {
  sni?: string;
  alpn?: string[];
  insecure?: boolean;
  fingerprint?: string;
  reality?: { publicKey: string; shortId?: string };
}

export interface TransportOptions {
  type: "ws" | "grpc" | "h2" | "http";
  path?: string;
  host?: string;
  serviceName?: string;
}

export interface ProxyBase {
  name: string;
  server: string;
  port: number;
  tls?: TlsOptions;
  transport?: TransportOptions;
}

export interface SsProxy extends ProxyBase {
  protocol: "ss";
  method: string;
  password: string;
}

export interface VmessProxy extends ProxyBase {
  protocol: "vmess";
  uuid: string;
  alterId?: number;
  cipher?: string;
}

export interface VlessProxy extends ProxyBase {
  protocol: "vless";
  uuid: string;
  flow?: string;
}

export interface TrojanProxy extends ProxyBase {
  protocol: "trojan";
  password: string;
}

export interface Hysteria2Proxy extends ProxyBase {
  protocol: "hysteria2";
  password: string;
  obfs?: string;
  upMbps?: number;
  downMbps?: number;
}

export interface TuicProxy extends ProxyBase {
  protocol: "tuic";
  uuid: string;
  password: string;
  congestionControl?: string;
  udpRelayMode?: string;
}

export type Proxy = SsProxy | VmessProxy | VlessProxy | TrojanProxy | Hysteria2Proxy | TuicProxy;
