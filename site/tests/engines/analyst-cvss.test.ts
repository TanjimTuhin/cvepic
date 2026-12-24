// T19: the Analyst Lab's CVSS vector parser (engines/analyst/cvss.ts). v2, v3.0, v3.1 and v4.0
// base vectors are broken into metrics with a meaning each; anything else is "not readable".
import { describe, expect, it } from "vitest";
import { cvssMeaning, cvssMetricName, parseCvssVector } from "../../../engines/analyst/cvss";

const pairs = (v: string | null) => {
  const r = parseCvssVector(v);
  return r.ok ? r.metrics.map((m) => `${m.key}:${m.value}`) : r.reason;
};

describe("parseCvssVector: valid vectors", () => {
  it("v3.1 base vector, metrics in standard order", () => {
    const r = parseCvssVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expect(r.ok && r.version).toBe("3.1");
    expect(pairs("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toEqual([
      "AV:N", "AC:L", "PR:N", "UI:N", "S:U", "C:H", "I:H", "A:H",
    ]);
  });

  it("v3.0 base vector, parts in any order", () => {
    const r = parseCvssVector("CVSS:3.0/AC:H/AV:L/PR:H/UI:R/S:C/C:L/I:N/A:L");
    expect(r.ok && r.version).toBe("3.0");
    expect(pairs("CVSS:3.0/AC:H/AV:L/PR:H/UI:R/S:C/C:L/I:N/A:L")).toEqual([
      "AV:L", "AC:H", "PR:H", "UI:R", "S:C", "C:L", "I:N", "A:L",
    ]);
  });

  it("v3.1 with temporal parts keeps them apart as text", () => {
    const r = parseCvssVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:P/RL:O/RC:C");
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.metrics).toHaveLength(8);
      expect(r.extra).toEqual(["E:P", "RL:O", "RC:C"]);
    }
  });

  it("v2 base vector, also in parentheses", () => {
    for (const v of ["AV:N/AC:M/Au:N/C:P/I:P/A:C", "(AV:N/AC:M/Au:N/C:P/I:P/A:C)"]) {
      const r = parseCvssVector(v);
      expect(r.ok && r.version, v).toBe("2.0");
      expect(pairs(v)).toEqual(["AV:N", "AC:M", "Au:N", "C:P", "I:P", "A:C"]);
    }
  });

  it("v4.0 base vector", () => {
    const v = "CVSS:4.0/AV:P/AC:H/AT:P/PR:L/UI:A/VC:H/VI:L/VA:N/SC:N/SI:L/SA:H";
    const r = parseCvssVector(v);
    expect(r.ok && r.version).toBe("4.0");
    expect(pairs(v)).toEqual(["AV:P", "AC:H", "AT:P", "PR:L", "UI:A", "VC:H", "VI:L", "VA:N", "SC:N", "SI:L", "SA:H"]);
  });

  it("v4.0 with threat and supplemental parts", () => {
    const r = parseCvssVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/U:Amber");
    expect(r.ok && r.extra).toEqual(["E:A", "U:Amber"]);
  });

  it("every parsed metric has a name and a meaning for its value", () => {
    for (const v of [
      "AV:L/AC:H/Au:M/C:N/I:N/A:N",
      "AV:A/AC:L/Au:S/C:C/I:C/A:C",
      "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:C/C:N/I:L/A:H",
      "CVSS:4.0/AV:A/AC:L/AT:N/PR:H/UI:P/VC:N/VI:N/VA:N/SC:H/SI:H/SA:H",
    ]) {
      const r = parseCvssVector(v);
      expect(r.ok, v).toBe(true);
      if (!r.ok) continue;
      for (const m of r.metrics) {
        expect(cvssMetricName(m).length, `${v} ${m.key}`).toBeGreaterThan(3);
        expect(cvssMeaning(m).label.length, `${v} ${m.key}:${m.value}`).toBeGreaterThan(2);
        expect(cvssMeaning(m).text.length, `${v} ${m.key}:${m.value}`).toBeGreaterThan(10);
      }
    }
  });

  it("UI means different things in v3 (N/R) and v4 (N/P/A)", () => {
    const v3 = parseCvssVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H");
    const v4 = parseCvssVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N");
    expect(v3.ok && v4.ok).toBe(true);
    if (v3.ok && v4.ok) {
      expect(cvssMeaning(v3.metrics[3]).label).not.toBe(cvssMeaning(v4.metrics[4]).label);
    }
    // v2 impact P means "partial", v3 C:L means "low"
    const v2 = parseCvssVector("AV:N/AC:L/Au:N/C:P/I:N/A:N");
    expect(v2.ok && cvssMeaning(v2.metrics[3]).label).toMatch(/partial/i);
  });

  it("AC in v4 means security protections (FIRST CVSS v4.0), not the v3 'conditions' moved to AT", () => {
    const v3 = parseCvssVector("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H");
    const v4 = parseCvssVector("CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N");
    expect(v3.ok && v4.ok).toBe(true);
    if (v3.ok && v4.ok) {
      const ac4 = cvssMeaning(v4.metrics[1]).text;
      expect(ac4).not.toBe(cvssMeaning(v3.metrics[1]).text);
      expect(ac4).toMatch(/protection|defen[cs]e|secret/i);
      expect(cvssMeaning(v4.metrics[2]).text).toMatch(/set up|running/i); // AT:P carries the conditions
    }
  });
});

describe("parseCvssVector: missing, unknown and broken vectors (never throws)", () => {
  it.each([
    [null, "missing"],
    ["", "missing"],
    ["   ", "missing"],
  ])("%j is missing", (v, reason) => {
    expect(parseCvssVector(v)).toEqual({ ok: false, reason });
  });

  it.each([
    ["CVSS:5.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "unknown-version"],
    ["CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "unknown-version"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "malformed"], // A missing
    ["CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed"], // bad value
    ["CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed"], // duplicate
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/", "malformed"], // empty part
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E", "malformed"],
    ["CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "malformed"], // AT missing
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:R/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "malformed"], // v3 UI value
    ["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed"], // v3 parts without the prefix
    ["AV:N/AC:L/Au:N/C:P/I:P", "malformed"],
    ["<script>alert(1)</script>", "malformed"],
    ["not a vector", "malformed"],
    ["CVSS:3.1", "malformed"],
    ["CVSS:3.1/" + "AV:N/".repeat(200), "malformed"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/__proto__:X", "malformed"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:toString", "malformed"],
  ])("%j is %s", (v, reason) => {
    expect(parseCvssVector(v)).toEqual({ ok: false, reason });
  });

  it("non-string input is malformed, not a crash", () => {
    expect(parseCvssVector(42 as unknown as string)).toEqual({ ok: false, reason: "malformed" });
    expect(parseCvssVector(undefined)).toEqual({ ok: false, reason: "missing" });
  });
});
