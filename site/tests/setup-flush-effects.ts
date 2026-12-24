// Preact runs useEffect callbacks and their cleanups on a timer after paint
// (about 35 ms in jsdom). A test file's last render can leave such a timer pending
// when Vitest tears the jsdom globals down, which then throws "removeEventListener
// is not defined" as an unhandled error. Waiting once at the end of each file lets
// those timers run while the globals still exist.
import { afterAll } from "vitest";

afterAll(async () => {
  if (typeof window !== "undefined") await new Promise((done) => setTimeout(done, 100));
});
