// Made-up data for the dev-only component gallery. Not a real CVE, vendor or product.
import type { CveRecord } from "../lib/data-types";

export const SAMPLE_RECORD: CveRecord = {
  schemaVersion: 1,
  id: "CVE-2099-0001",
  title: "Sample SQL injection in the Example Shop search box",
  description: "Made-up record for the component gallery.",
  published: "2099-01-02",
  updated: "2099-02-03",
  state: "PUBLISHED",
  cvss: { score: 9.8, severity: "CRITICAL", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", source: "cna" },
  cwe: ["CWE-89"],
  cweSource: "cna",
  affected: [
    { vendor: "Example Corp", vendorSlug: "examplecorp", product: "Example Shop", productSlug: "exampleshop", versions: "< 2.0" },
    { vendor: null, vendorSlug: null, product: null, productSlug: null, versions: "all" },
  ],
  kev: { added: "2099-03-01", due: "2099-03-22" },
  epss: { score: 0.97123, percentile: 0.9991 },
  engine: "sqli",
  engineSource: "cwe",
  featured: false,
  references: Array.from({ length: 12 }, (_, i) => `https://example.org/advisory/${i + 1}`),
};

export const SAMPLE_TASKS = [
  { id: "overview", title: "Overview", status: "done" as const },
  { id: "affected", title: "Who is affected", status: "current" as const },
  { id: "lab", title: "Simulation lab", status: "todo" as const },
];
