import { describe, it, expect } from "vitest";
import { isBlockedUrl } from "../../src/lib/ssrf";

describe("isBlockedUrl — blocked literals and schemes", () => {
  it.each([
    "https://127.0.0.1/sub",
    "https://127.0.1.1/sub",
    "https://10.0.0.1/sub",
    "https://172.16.0.1/sub",
    "https://172.31.255.255/sub",
    "https://192.168.1.1/sub",
    "https://169.254.169.254/latest/meta-data",
    "https://0.0.0.0/sub",
    "https://[::1]/sub",
    "https://[fc00::1]/sub",
    "https://[fd12:3456::1]/sub",
    "https://[fe80::1]/sub",
    "https://[::ffff:127.0.0.1]/sub",
    "https://[::ffff:7f00:1]/sub",
    "https://[::]/sub",
    "https://localhost/sub",
    "https://LOCALHOST/sub",
    "https://localhost./sub",
    "https://metadata.google.internal/computeMetadata/v1/",
    "http://example.com/sub",
    "ftp://example.com/sub",
    "example.com/sub",
    "not a url",
    "",
  ])("blocks %s", (url) => {
    expect(isBlockedUrl(url)).toBe(true);
  });
});

describe("isBlockedUrl — allowed public https", () => {
  it.each([
    "https://example.com/sub",
    "https://sub.example.com:8443/path?x=1",
    "https://8.8.8.8/sub",
    "https://172.15.0.1/sub",
    "https://172.32.0.1/sub",
    "https://192.169.0.1/sub",
    "https://169.253.169.253/sub",
    "https://[2606:4700:4700::1111]/sub",
    "https://localhost.example.com/sub",
  ])("allows %s", (url) => {
    expect(isBlockedUrl(url)).toBe(false);
  });
});
