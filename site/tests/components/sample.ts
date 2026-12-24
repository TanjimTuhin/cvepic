// A made-up record for component tests (not a real CVE). Text fields carry markup on
// purpose: components must show it as text, never as HTML.
import type { CveRecord } from "../../src/lib/data-types";

export function sampleRecord(over: Partial<CveRecord> = {}): CveRecord {
  return {
    schemaVersion: 1,
    id: "CVE-2099-0001",
    title: "Example <img src=x onerror=alert(1)> title",
    description: "A sample description.",
    published: "2099-01-02",
    updated: "2099-02-03",
    state: "PUBLISHED",
    cvss: { score: 9.8, severity: "CRITICAL", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", source: "cna" },
    cwe: ["CWE-89"],
    cweSource: "cna",
    affected: [
      { vendor: "Example Corp", vendorSlug: "examplecorp", product: "Widget <script>", productSlug: "widget", versions: "< 2.0" },
      { vendor: null, vendorSlug: null, product: null, productSlug: null, versions: "all" },
    ],
    kev: { added: "2099-03-01", due: "2099-03-22" },
    epss: { score: 0.97123, percentile: 0.9991 },
    engine: "sqli",
    engineSource: "cwe",
    featured: false,
    references: ["https://example.org/advisory/1", "https://example.org/patch/1"],
    ...over,
  };
}
