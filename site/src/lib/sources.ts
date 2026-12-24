// The four public data sources (CLAUDE.md "Data rules"), shared by the footer and /about/ (T23).
// Names and terms summaries live in content/i18n/en.json under footer.sources.<id> and
// about.sources.<id>; this file only holds the official URLs.

export interface DataSource {
  id: "cve" | "kev" | "epss" | "cwe";
  /** The source's home page. */
  href: string;
  /** Where the source states its own terms of use or licence. */
  termsHref: string;
}

export const DATA_SOURCES: readonly DataSource[] = [
  // The cvelistV5 README: "use the content ... per the CVE Program Terms of Use".
  { id: "cve", href: "https://github.com/CVEProject/cvelistV5", termsHref: "https://www.cve.org/Legal/TermsOfUse" },
  // CISA publishes the catalog's data in cisagov/kev-data under CC0 1.0.
  { id: "kev", href: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", termsHref: "https://github.com/cisagov/kev-data" },
  // The EPSS FAQ: free to use, "Attribution is requested when EPSS data is used in publications or products."
  { id: "epss", href: "https://www.first.org/epss/", termsHref: "https://www.first.org/epss/faq" },
  { id: "cwe", href: "https://cwe.mitre.org/", termsHref: "https://cwe.mitre.org/about/termsofuse.html" },
];

/** The public source repository of CVEpiC itself. */
export const REPO_URL = "https://github.com/TanjimTuhin/cvepic";

/** GitHub private vulnerability reporting for this repository (no e-mail address anywhere). */
export const SECURITY_REPORT_URL = `${REPO_URL}/security/advisories/new`;
