// npm --prefix site run content:hash -- [--salt <32 hex>] "<answer>" ["<other accepted answer>" ...]   (T20)
// Prints the `salt:` and `answers:` lines for a room question, made exactly like T14's checkAnswer
// expects: hex SHA-256 of salt + normalised answer. For a choice question, hash the right
// option's `value`. The plain answers are never printed, so nothing secret is pasted into a room.
import { hashAnswer, MAX_ANSWER_LENGTH, normaliseAnswer, randomSalt } from "../src/lib/answers.ts";

const USAGE = 'usage: npm run content:hash -- [--salt <32 hex characters>] "<answer>" ["<another accepted answer>" ...]';
const fail = (message: string) => {
  console.error(`content:hash: ${message}`);
  console.error(USAGE);
  process.exit(2);
};

const args = process.argv.slice(2);
let salt: string | null = null;
const answers: string[] = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--salt") {
    const value = args[++i];
    if (value === undefined || !/^[0-9a-f]{32}$/.test(value)) fail("--salt needs 32 lower-case hex characters");
    salt = value;
  } else {
    answers.push(args[i]);
  }
}
if (answers.length === 0) fail("give at least one answer");
for (const answer of answers) {
  if (normaliseAnswer(answer) === "") fail("an answer is empty");
  if (answer.length > MAX_ANSWER_LENGTH) fail(`an answer is longer than ${MAX_ANSWER_LENGTH} characters`);
}
const useSalt = salt ?? randomSalt();
const hashes = await Promise.all(answers.map((a) => hashAnswer(useSalt, a)));
console.log(`salt: ${useSalt}`);
console.log("answers:");
for (const hash of hashes) console.log(`  - ${hash}`);
