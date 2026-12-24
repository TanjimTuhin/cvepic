// T14: answers are kept only as sha256(salt + normalise(answer)) (src/lib/answers.ts).
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { MAX_ANSWER_LENGTH, checkAnswer, hashAnswer, normaliseAnswer, randomSalt } from "../src/lib/answers";

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

describe("normaliseAnswer", () => {
  it("trims, lowercases and collapses spaces", () => {
    expect(normaliseAnswer("  CWE-89 ")).toBe("cwe-89");
    expect(normaliseAnswer("Adjacent \t  Network\n")).toBe("adjacent network");
    expect(normaliseAnswer("FLAG{Abc}")).toBe("flag{abc}");
    expect(normaliseAnswer("")).toBe("");
  });
});

describe("hashAnswer", () => {
  it("is the hex sha256 of salt + normalised answer (Web Crypto)", async () => {
    expect(await hashAnswer("s4lt", "  Network ")).toBe(sha("s4ltnetwork"));
    expect(await hashAnswer("", "x")).toBe(sha("x"));
    expect(await hashAnswer("é", "Ü")).toBe(sha("éü"));
  });

  it("differs by salt", async () => {
    expect(await hashAnswer("a", "yes")).not.toBe(await hashAnswer("b", "yes"));
  });
});

describe("checkAnswer", () => {
  const q = { salt: "salt-1", answers: [sha("salt-1cwe-79"), sha("salt-179")] };

  it("accepts any accepted answer, in any case and spacing", async () => {
    expect(await checkAnswer(q, "CWE-79")).toBe(true);
    expect(await checkAnswer(q, "  cwe-79  ")).toBe(true);
    expect(await checkAnswer(q, "79")).toBe(true);
  });

  it("rejects a wrong, empty or too long answer", async () => {
    expect(await checkAnswer(q, "CWE-89")).toBe(false);
    expect(await checkAnswer(q, "   ")).toBe(false);
    expect(await checkAnswer(q, `CWE-79${" ".repeat(MAX_ANSWER_LENGTH)}x`)).toBe(false);
  });

  it("never matches when the question has no accepted answer", async () => {
    expect(await checkAnswer({ salt: "s", answers: [] }, "anything")).toBe(false);
  });
});

describe("randomSalt", () => {
  it("is 32 hex characters and different each time", () => {
    const a = randomSalt();
    expect(a).toMatch(/^[0-9a-f]{32}$/);
    expect(randomSalt()).not.toBe(a);
  });
});
