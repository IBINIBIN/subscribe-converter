import { describe, it, expect } from "vitest";
import { Warnings } from "../../src/lib/warn";

describe("Warnings", () => {
  it("starts empty", () => {
    const w = new Warnings();
    expect(w.list).toEqual([]);
    expect(w.count()).toBe(0);
    expect(w.headerValue()).toBe("");
  });

  it("records each warning with code, message and optional source", () => {
    const w = new Warnings();
    w.add("duplicate", "dropped duplicate node", "https://a.example/sub");
    w.add("field-dropped", "unknown field skipped");
    expect(w.list).toHaveLength(2);
    expect(w.list[0]).toEqual({
      code: "duplicate",
      message: "dropped duplicate node",
      source: "https://a.example/sub",
    });
    expect(w.list[1]).toEqual({ code: "field-dropped", message: "unknown field skipped" });
  });

  it("count() is the total number of warnings", () => {
    const w = new Warnings();
    w.add("duplicate", "a");
    w.add("duplicate", "b");
    w.add("source-failed", "c");
    expect(w.count()).toBe(3);
  });

  it("headerValue() counts warnings per code as code=count;...", () => {
    const w = new Warnings();
    w.add("duplicate", "a");
    w.add("duplicate", "b");
    w.add("source-failed", "c");
    expect(w.headerValue()).toBe("duplicate=2;source-failed=1");
  });
});
