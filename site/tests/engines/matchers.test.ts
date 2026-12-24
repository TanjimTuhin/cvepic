// T15: the named matcher registry. Scenarios only name matchers; the code lives in the engine.
import { describe, expect, it } from "vitest";
import { createMatcherRegistry } from "../../../engines/core/matchers";

describe("createMatcherRegistry", () => {
  const reg = createMatcherRegistry({
    "has-quote": (v) => v.includes("'"),
    boom: () => {
      throw new Error("bug in a matcher");
    },
  });

  it("looks matchers up by name", () => {
    expect(reg.has("has-quote")).toBe(true);
    expect(reg.has("nope")).toBe(false);
    expect(reg.names()).toEqual(["boom", "has-quote"]);
  });

  it("runs a named matcher on the input", () => {
    expect(reg.test("has-quote", "a'b")).toBe(true);
    expect(reg.test("has-quote", "ab")).toBe(false);
  });

  it("an unknown name or a throwing matcher never matches", () => {
    expect(reg.test("nope", "a'b")).toBe(false);
    expect(reg.test("boom", "x")).toBe(false);
  });

  it("does not see Object.prototype names", () => {
    expect(reg.has("constructor")).toBe(false);
    expect(reg.has("__proto__")).toBe(false);
    expect(reg.test("toString", "x")).toBe(false);
  });

  it.each(["Has-Quote", "has quote", "has_quote", "", "-x", "a".repeat(41)])("rejects the bad name %j", (name) => {
    expect(() => createMatcherRegistry({ [name]: () => true })).toThrow();
  });

  it("rejects a matcher that is not a function", () => {
    expect(() => createMatcherRegistry({ x: "not code" as never })).toThrow();
  });

  it("cannot be changed after creation", () => {
    const names = reg.names() as string[];
    expect(() => names.push("x")).toThrow();
    expect(reg.has("x")).toBe(false);
  });
});
