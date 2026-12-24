// Answer checking (T14). A question never holds its answer in plain text: it holds
// sha256(salt + normalise(answer)) as hex, made with the browser's Web Crypto (SubtleCrypto).

/** Longest answer the site checks (and the input's maxlength). */
export const MAX_ANSWER_LENGTH = 200;

/** What every answer is compared as: trimmed, lower case, runs of white space made one space. */
export function normaliseAnswer(answer: string): string {
  return answer.trim().toLowerCase().replace(/\s+/g, " ");
}

function hex(bytes: ArrayBuffer | Uint8Array): string {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Hex SHA-256 of `salt + normaliseAnswer(answer)` (UTF-8). */
export async function hashAnswer(salt: string, answer: string): Promise<string> {
  const data = new TextEncoder().encode(salt + normaliseAnswer(answer));
  return hex(await crypto.subtle.digest("SHA-256", data));
}

/** A random 128-bit salt as hex. */
export function randomSalt(): string {
  return hex(crypto.getRandomValues(new Uint8Array(16)));
}

/** True when the learner's answer matches one of the question's accepted answer hashes. */
export async function checkAnswer(question: { salt: string; answers: readonly string[] }, answer: string): Promise<boolean> {
  if (answer.length > MAX_ANSWER_LENGTH || normaliseAnswer(answer) === "") return false;
  const hash = await hashAnswer(question.salt, answer);
  return question.answers.includes(hash);
}
