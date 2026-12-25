import type { Warning } from "../model/profile";

export class Warnings {
  list: Warning[] = [];

  add(code: string, message: string, source?: string): void {
    this.list.push(source === undefined ? { code, message } : { code, message, source });
  }

  count(): number {
    return this.list.length;
  }

  headerValue(): string {
    const counts = new Map<string, number>();
    for (const w of this.list) counts.set(w.code, (counts.get(w.code) ?? 0) + 1);
    return [...counts].map(([code, n]) => `${code}=${n}`).join(";");
  }
}
