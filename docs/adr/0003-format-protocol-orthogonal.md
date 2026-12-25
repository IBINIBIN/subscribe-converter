# Format and Protocol are orthogonal

**Format** (the container: link-list, base64, clash-yaml, singbox-json) and **Protocol** (ss, vmess, vless, trojan, hysteria2, tuic) are orthogonal dimensions. Formats own container traversal and sniffing; Codecs own per-protocol field mapping — so every protocol works with every format without N×M duplications of container logic.
