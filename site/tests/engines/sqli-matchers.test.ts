// T16: the SQL Injection engine's toy query reader and its three named matchers. The reader is
// hand-written and linear (no regex), so no input can make it slow (ReDoS).
import { describe, expect, it } from "vitest";
import { analyseValue } from "../../../engines/sqli/analyse";
import { sqliMatchers } from "../../../engines/sqli/matchers";

const m = (name: string, value: string) => sqliMatchers.test(name, value);

describe("analyseValue (the value as the made-up app puts it in quotes)", () => {
  it("plain text stays inside the quotes: valid, nothing injected", () => {
    for (const v of ["history", "", "-- not a comment inside quotes", "1=1", "OR TRUE"]) {
      expect(analyseValue(v), v).toEqual({ valid: true, injected: false, alwaysTrue: false, comment: false, keepsAppRows: true, literal: v });
    }
  });

  it("a doubled quote is an escaped quote, not the end of the text", () => {
    expect(analyseValue("O''Brien")).toMatchObject({ valid: true, injected: false, literal: "O'Brien" });
  });

  it("a lone quote leaves the text open: syntax error", () => {
    for (const v of ["'", "O'Brien", "abc'", "' OR 1=1", "' OR 'a'='a' '", "'; x", "' (", "' OR"]) {
      expect(analyseValue(v).valid, v).toBe(false);
    }
  });

  it("an OR with two equal values makes the condition always true", () => {
    for (const v of ["' OR '1'='1", "' or 'a'='a", "x' OR 1=1 --", "' OR TRUE --", "' AND 'a'='b' OR 'z'='z"]) {
      expect(analyseValue(v), v).toMatchObject({ valid: true, injected: true, alwaysTrue: true });
    }
  });

  it("unequal values, AND-only or FALSE are not always true", () => {
    for (const v of ["' OR '1'='2", "' AND '1'='1", "' OR FALSE --", "' OR 'a'='a' AND 'b'='c"]) {
      expect(analyseValue(v), v).toMatchObject({ valid: true, alwaysTrue: false });
    }
  });

  it("conditions ANDed onto the app's own say whether its normal rows still match", () => {
    expect(analyseValue("maps' AND 'a'='a")).toMatchObject({ valid: true, keepsAppRows: true, literal: "maps" });
    expect(analyseValue("maps' AND 'a'='b")).toMatchObject({ valid: true, keepsAppRows: false });
    expect(analyseValue("maps' AND FALSE OR TRUE --")).toMatchObject({ keepsAppRows: false, alwaysTrue: true });
  });

  it("-- after the closing quote cuts off the rest of the query", () => {
    expect(analyseValue("staff'--")).toMatchObject({ valid: true, injected: true, comment: true, literal: "staff" });
    expect(analyseValue("' -- anything ' here")).toMatchObject({ valid: true, comment: true });
  });

  it("only the standard -- comment is known (no product-specific syntax)", () => {
    expect(analyseValue("x'#").valid).toBe(false);
    expect(analyseValue("x'/*").valid).toBe(false);
    expect(analyseValue("x'; --").valid).toBe(false);
  });

  it("is fast on long, hostile inputs (linear, no backtracking)", () => {
    const inputs = ["'".repeat(500), "' OR ".repeat(100), "-".repeat(500), "' OR 1=1 ".repeat(55), "''".repeat(250)];
    const t0 = performance.now();
    for (let i = 0; i < 200; i++) for (const v of inputs) analyseValue(v);
    expect(performance.now() - t0).toBeLessThan(1000);
  });
});

describe("sqli matchers", () => {
  it("has exactly the three named matchers", () => {
    expect(sqliMatchers.names()).toEqual(["always-true", "comment-truncation", "quote-breaks-query"]);
  });

  it("quote-breaks-query: a quote that breaks the query", () => {
    expect(m("quote-breaks-query", "O'Brien")).toBe(true);
    expect(m("quote-breaks-query", "'")).toBe(true);
    expect(m("quote-breaks-query", "O''Brien")).toBe(false);
    expect(m("quote-breaks-query", "history")).toBe(false);
    expect(m("quote-breaks-query", "' OR '1'='1")).toBe(false);
  });

  it("always-true: a valid always-true condition", () => {
    expect(m("always-true", "' OR '1'='1")).toBe(true);
    expect(m("always-true", "' OR 1=1")).toBe(false); // the app's closing quote breaks it
    expect(m("always-true", "' OR '1'='2")).toBe(false);
    expect(m("always-true", "history")).toBe(false);
  });

  it("comment-truncation: a valid query cut short by --", () => {
    expect(m("comment-truncation", "staff'--")).toBe(true);
    expect(m("comment-truncation", "' OR 1=1 --")).toBe(true);
    expect(m("comment-truncation", "staff--")).toBe(false);
    expect(m("comment-truncation", "staff' -")).toBe(false);
  });
});
