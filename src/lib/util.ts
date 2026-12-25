/** Padding- and whitespace-tolerant base64 decoder (URL-safe alphabet accepted). */
export function decodeBase64Flexible(input: string): string | null {
  const cleaned = input.replace(/[\s\r\n]+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (cleaned.length === 0) return null;
  if (cleaned.length === 1) return null;
  const padded = cleaned.padEnd(cleaned.length + ((4 - (cleaned.length % 4)) % 4), "=");
  try {
    const bytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

export function encodeBase64(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}
