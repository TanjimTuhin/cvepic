# CVEpiC — Design Document

Dec 23, 2026 · @Al

## 1. Overview

CVEpiC হলো TryHackMe ধাঁচের একটা বিনামূল্যের শেখার ওয়েবসাইট। এখানে পৃথিবীর প্রতিটা CVE-র জন্য একটা “room” থাকবে, আর হাতে-কলমে lab পুরোটা ব্রাউজারে simulation হিসেবে চলবে। কোনো সার্ভার, VPS বা পেইড hosting লাগবে না।

**কেন:** TryHackMe বা HackTheBox-এর CVE room হাতে গোনা কয়েকটা, এবং অনেকগুলো পেইড। আবার NVD-র মতো ডেটাবেস শুধু তথ্য দেয়, শেখায় না। এই সাইট সেই ফাঁক পূরণ করবে: যেকোনো CVE খুঁজে সেটা কী, কীভাবে কাজ করে, কীভাবে ধরা যায় আর কীভাবে ঠিক করা যায়, তা ধাপে ধাপে শেখা যাবে।

| দর্শক | তারা কী চায় |
| --- | --- |
| ছাত্র ও গবেষক | দুর্বলতার ধরন গভীরভাবে বোঝা, learning path, অনুশীলন |
| Security পেশাদার | দ্রুত কোনো CVE বোঝা, exploited কি না, ধরা ও ঠিক করার উপায় |
| সাধারণ মানুষ | সহজ ভাষায় "কী ঘটেছিল" আর "আমার কী করা উচিত" |
| মালিক (portfolio) | একটা বাস্তব, চালু প্রকল্প যা দক্ষতা দেখায় |

**এক বাক্যে:** "প্রতিটা CVE, হাতে-কলমে শিখুন — বিনামূল্যে, শুধু ব্রাউজারে।"

**নাম:** CVEpiC (CVE + epic)। “CVE” শব্দটা MITRE-এর ট্রেডমার্ক বলে ধরা হয়, তাই footer ও About পেজে লেখা থাকবে: “CVE is a registered trademark of The MITRE Corporation. CVEpiC is not affiliated with MITRE or the CVE Program.”

## 2. Goals, non-goals, anti-goals

প্রথম সংস্করণের লক্ষ্য একটাই: সব CVE খুঁজে পাওয়া যাবে, আর প্রতিটার একটা শেখার room থাকবে, শূন্য খরচে।

**Goals**

- সব প্রকাশিত CVE সার্চ করা যাবে, প্রতিদিন স্বয়ংক্রিয় আপডেট হবে
- প্রতিটা CVE-র একটা room: কী, কারা আক্রান্ত, কীভাবে কাজ করে, ধরা, ঠিক করা, প্রশ্ন
- দুর্বলতার ধরন অনুযায়ী ব্রাউজার simulation lab
- Learning path, progress, badge
- পুরো সাইট বিনামূল্যে চলবে (GitHub Pages + GitHub Actions)
- পরে VPS-এ যাওয়ার পথ খোলা থাকবে, কিছু নতুন করে বানাতে হবে না

**Non-goals (প্রথম সংস্করণে নয়)**

- আসল vulnerable মেশিন বা Docker lab
- Login, অনলাইন leaderboard, বিশ্বাসযোগ্য সার্টিফিকেট
- প্রতিটা CVE-র হাতে লেখা গভীর room
- নিজস্ব CVSS score বা নিজস্ব vulnerability analysis

**Anti-goals (এগুলো ঘটলে প্রকল্প ব্যর্থ, কাজ করলেও)**

- সাইট আসল software-এর বিরুদ্ধে কাজ করা exploit বা আক্রমণের নির্দেশিকা হয়ে যাওয়া
- ভুল তথ্য বা ভুল প্রশ্ন, যা শিক্ষার্থীকে ভুল শেখায়
- Security সাইট নিজেই হ্যাক হওয়া (যেমন CVE-র বিবরণ থেকে XSS)
- লুকানো খরচ তৈরি হওয়া

**সাফল্য কাকে বলব (MVP)**

- সব CVE সার্চ ও room হিসেবে খোলা যায়, ডেটা ২৪ ঘণ্টার বেশি পুরোনো নয়
- ৩টা simulation engine, ৩টা Featured Room আর Beginner path সম্পূর্ণভাবে কাজ করে
- একজন নতুন শিক্ষার্থী কারও সাহায্য ছাড়াই একটা room শেষ করতে পারে
- মাসিক খরচ: ০ টাকা

## 3. Decisions and constraints

নিচের সিদ্ধান্তগুলো আলোচনায় ঠিক হয়েছে। "আমার সিদ্ধান্ত" চিহ্নিতগুলো আপনি সরাসরি বলেননি; আমি আপনার লক্ষ্য দেখে বেছে নিয়েছি, চাইলে বদলানো যাবে।

| বিষয় | সিদ্ধান্ত | কে ঠিক করেছে |
| --- | --- | --- |
| পরিধি | পৃথিবীর সব CVE | আপনি |
| সাইটের ধরন | TryHackMe-ধাঁচের CVE room, walkthrough | আপনি |
| Lab | পুরোটা ব্রাউজারে simulation, কোনো আসল মেশিন নয় | আপনি |
| বাজেট | শূন্য; পরে VPS আসতে পারে | আপনি |
| দর্শক | ছাত্র, পেশাদার, সাধারণ মানুষ, portfolio | আপনি |
| Room-এর উৎস | দুর্বলতার ধরন (CWE) অনুযায়ী simulation engine + বিখ্যাত CVE-র Featured Room | আপনার অনুমোদিত দিকনির্দেশ |
| সাইটের ভাষা | Content ইংরেজিতে; বাংলা UI ও অনুবাদ পরের ধাপে | আমার সিদ্ধান্ত |
| Login ও leaderboard | প্রথম সংস্করণে নেই; Phase 4-এ Cloudflare দিয়ে | আমার সিদ্ধান্ত |
| Stack | Astro + Preact + Tailwind, Python pipeline, GitHub Pages | আমার সিদ্ধান্ত |

**ভাষা কেন ইংরেজি আগে:** CVE-র সব অফিসিয়াল ডেটা ইংরেজিতে, আন্তর্জাতিক দর্শক আর portfolio-র জন্যও ইংরেজি বেশি কাজে আসে। দুই ভাষায় শুরু করলে প্রতিটা হাতে লেখা room দুইবার লিখতে হয়, যা MVP-কে ধীর করবে। তবে শুরু থেকেই সব UI লেখা একটা অনুবাদ ফাইলে রাখা হবে, যাতে বাংলা যোগ করা সহজ হয়।

**Constraints**

- **খরচ:** মাসে ০ টাকা। কোনো পেইড API, AI API বা সার্ভার নয়।
- **Hosting সীমা:** GitHub Pages-এর সাইজ ও bandwidth সীমা (আমার জানা মতে প্রায় ১ GB সাইট); Data Spike-এ যাচাই হবে।
- **ডেটার শর্ত:** CVE Program Terms of Use, CISA KEV, FIRST EPSS — সবার উৎস উল্লেখ বাধ্যতামূলক।
- **নিরাপত্তা নীতি:** simulation শুধু ধারণা দেখাবে, কাল্পনিক অ্যাপে; আসল software-এর বিরুদ্ধে কাজ করা exploit কোথাও থাকবে না।
- **রক্ষণাবেক্ষণকারী:** একজন (আপনি), পার্ট-টাইম; তাই সবকিছু যতটা সম্ভব স্বয়ংক্রিয় হবে।

## 4. Approaches considered

বেছে নেওয়া পথ A: দুর্বলতার ধরন অনুযায়ী simulation engine, সাথে হাতে লেখা Featured Room।

| পথ | কীভাবে | সুবিধা | অসুবিধা | সিদ্ধান্ত |
| --- | --- | --- | --- | --- |
| A. CWE-ভিত্তিক engine | \~১৫–২০টা engine; প্রতিটা CVE তার CWE অনুযায়ী engine পায় | বিনামূল্যে, সব CVE কভার করা যায়, engine বাড়লে কভারেজ বাড়ে | সাধারণ room একরকম লাগে; CWE না থাকলে engine নেই | **বেছে নেওয়া** |
| B. AI দিয়ে প্রতিটা room | প্রতিটা CVE-র room AI লেখে | প্রতিটা room আলাদা | API খরচ; ভুল তথ্যের ঝুঁকি | বাদ (খরচ) |
| C. শুধু হাতে বাছাই করা room | কয়েকশো room হাতে লেখা | মান সবচেয়ে ভালো | "সব CVE" লক্ষ্য পূরণ হয় না | Featured Room হিসেবে A-র অংশ |
| D. আসল Docker lab | শিক্ষার্থী নিজের PC-তে lab চালায় | সবচেয়ে বাস্তব | আপনি browser simulation বেছেছেন | পরের ধাপে, ঐচ্ছিক |

**Hosting-এর বিকল্প:** Cloudflare D1 বা Neon-এর মতো ডাটাবেসও বিবেচনা করা হয়েছিল। কিন্তু static JSON ফাইলে কোনো চালু সার্ভার লাগে না, দৈনিক query সীমা নেই, আর হ্যাক হওয়ার মতো সার্ভারও থাকে না। তাই শুরুতে static ফাইল, পরে দরকার হলে ডাটাবেস।

## 5. System architecture

প্রথম সংস্করণে কোনো চালু সার্ভার বা ভাড়া করা ডাটাবেস নেই: GitHub Actions প্রতিদিন ডেটা এনে static ফাইল বানায়, আর ব্রাউজার সেই ফাইল পড়ে সব কাজ করে।

*Diagram: A daily pipeline turns public data into static files; no server runs (system architecture · 4 sources, 1 pipeline, static hosting, browser)*

CVE List V5 · all CVE records\
CISA KEV · exploited CVEs\
FIRST EPSS · exploit probability\
MITRE CWE · weakness types\
GitHub Actions: daily Python pipeline · Fetch · Normalize · Map CWE · Generate · Validate\
GitHub Pages: free static hosting · Site: HTML, JS, CSS · Data: JSON shards + search index\
Learner's browser: all logic runs here · Search · MiniSearch, filters · Room + simulation · fake app, fake terminal · Progress · saved in IndexedDB\
build and deploy\
loads only the files it needs

Phase 4-এ login ও leaderboard লাগলে Cloudflare Workers আর D1 (বিনামূল্যের স্তর) এই ছবিতে ব্রাউজারের পাশে যোগ হবে। VPS এলে একই JSON ফাইল SQLite বা PostgreSQL-এ লোড করে একটা API (FastAPI) বসানো যাবে, frontend প্রায় অপরিবর্তিত থাকবে।

## 6. Data pipeline and data model

Python-এ লেখা একটা pipeline প্রতিদিন GitHub Actions-এ চলবে এবং চারটা উৎসকে এক ফরম্যাটে এনে static JSON ফাইল বানাবে।

| উৎস | কী দেয় | কীভাবে আনা হবে |
| --- | --- | --- |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | সব CVE record (অফিসিয়াল) | প্রথমবার baseline zip, তারপর delta zip |
| CISA KEV | কোন CVE সক্রিয়ভাবে exploit হচ্ছে | প্রতিদিন একটা JSON |
| FIRST EPSS | ৪০ দিনে exploit হওয়ার সম্ভাবনা | প্রতিদিন একটা CSV |
| MITRE CWE তালিকা | দুর্বলতার ধরনের নাম ও ব্যাখ্যা | মাসে একবার |

**Pipeline-এর ধাপ**

1. **Fetch** — শুধু নতুন বা বদলানো CVE আনা; আগের অবস্থা GitHub Actions cache-এ রাখা
2. **Normalize** — সব উৎস মিলিয়ে এক record; CNA-র CVSS আগে, না থাকলে ADP-র; দুটোই না থাকলে "Not scored" (NVD পঞ্চম উৎস হিসেবে আপাতত নয় — §16.5)
3. **Clean** — vendor নামের alias তালিকা দিয়ে একই নাম করা (যেমন “microsoft corp” → “microsoft”); HTML সরিয়ে শুধু লেখা রাখা; `exploit` tag-যুক্ত reference আর পরিচিত exploit/PoC সাইটের লিংক বাদ (§16.4)
4. **Map** — CWE (আগে CNA-র, CNA না দিলে ADP/CISA-র; `cweSource`, §16.8) থেকে simulation engine, না পেলে CWE parent, না পেলে বিবরণের স্পষ্ট keyword থেকে অনুমান (`engineSource`: `cwe` / `cwe-parent` / `inferred`, §16.6); কিছুই না মিললে `engine: null`
5. **Generate** — shard ফাইল, সার্চ index, তালিকা, trend-এর হিসাব
6. **Validate** — schema পরীক্ষা, CVE সংখ্যা হঠাৎ কমে গেলে deploy বন্ধ
7. **Deploy** — Astro build করে GitHub Pages-এ; তৈরি ডেটা repo-তে commit হবে না

**CVE record-এর ফরম্যাট**

```json
{
  "id": "CVE-2021-44228",
  "title": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP",
  "description": "...",
  "published": "2021-12-10",
  "updated": "2023-11-07",
  "state": "PUBLISHED",
  "cvss": {"score": 10.0, "severity": "CRITICAL", "vector": "CVSS:3.1/AV:N/...", "source": "cna"},
  "cwe": ["CWE-502", "CWE-917"],
  "cweSource": "cna",
  "affected": [{"vendor": "Apache Software Foundation", "vendorSlug": "apachesoftwarefoundation",
                "product": "Apache Log4j2", "productSlug": "apachelog4j2", "versions": "2.0-beta9 to 2.14.1"}],
  "kev": {"added": "2021-12-10", "due": "2021-12-24"},
  "epss": {"score": 0.97, "percentile": 0.99},
  "engine": "deserialization",
  "engineSource": "cwe",
  "featured": true,
  "references": ["https://..."]
}
```

`affected[].vendor` ও `product` হলো display name: পুরো ডেটাসেটে ওই group-এর সবচেয়ে বেশি ব্যবহৃত আসল বানান (case সহ)। `vendorSlug` ও `productSlug` হলো group-এর match key থেকে বানানো স্থির, URL-safe id (শুধু a-z, 0-9 ও hyphen); display name বদলালেও slug বদলায় না। Vendor পেজ ও URL (`/vendor/{vendorSlug}`) সবসময় slug ব্যবহার করে, কখনো display name নয়। নিয়ম: `pipeline/vendors.py`। CNA কোনো vendor না দিলে, বা placeholder দিলে (`n/a`, `unknown`, `unspecified`, `none`, `-` ইত্যাদি; তালিকা `PLACEHOLDER_VENDORS`), `vendor` ও `vendorSlug` দুটোই `null`: কোনো vendor পেজ হয় না, সাইটে লেখা থাকে "Vendor not specified" (T06-এ owner-এর সিদ্ধান্ত)। Product-এর বেলায়ও একই তালিকা: `product` ও `productSlug` দুটোই `null`, সাইটে "Product not specified"। `references`-এ শুধু `https://` লিংক থাকে: `http://` লিংক বাদ না দিয়ে `https://`-এ বদলানো হয়, তারপর একই লিংক একবারই রাখা হয় (অন্য scheme বাদ)। `exploit` tag ও exploit/PoC সাইটের লিংক বাদ (§16.4)। `cvss.source` হলো `"cna"` বা `"adp"`; কোনো score না থাকলে `cvss` = `null` (সাইটে "Not scored")। `engineSource` হলো `"cwe"`, `"cwe-parent"` বা `"inferred"`; `engine` null হলে এটাও null (§16.5, §16.6)। `cwe` আসে CNA থেকে; CNA কোনো CWE না দিলে ADP (CISA) থেকে। `cweSource` হলো `"cna"` বা `"adp"`; `cwe` খালি হলে null (§16.8)।

**ফাইলের বিন্যাস**

| পথ | কী থাকে | কখন লোড হয় |
| --- | --- | --- |
| `/data/cve/{year}/{id ভাগ 500}.json.gz` | প্রতি shard-এ \~৫০০টা পূর্ণ record | Room খুললে; ID থেকেই পথ বের হয় |
| `/data/index/{year}.json.gz` | ID, ছোট শিরোনাম, vendor, severity, KEV | সার্চে (MiniSearch) |
| `/data/vendor/{vendorSlug}.json.gz` | একটা vendor-এর সব CVE ID (বড় হলে বছর অনুযায়ী ভাগ) | Vendor পেজে |
| `/data/lists/kev.json.gz`, `recent.json.gz`, `featured.json.gz` | তৈরি তালিকা | Home ও Explore-এ |
| `/data/stats/trends.json.gz` | আগে থেকে হিসাব করা সংখ্যা | Trends পেজে |
| `/data/meta.json.gz` | সর্বশেষ আপডেট, মোট সংখ্যা, schema version | সব পেজে |

Schema-তে `schemaVersion` থাকবে, যাতে পরে VPS-এর ডাটাবেসে একই ফরম্যাট লোড করা যায়।

**File formats (T06, `pipeline/generate.py`):** all files are compact UTF-8 JSON, stored
gzip-compressed as `.json.gz` (owner decision at T06). The site fetches them and decompresses
them with `DecompressionStream`; if the bytes do not start with the gzip magic `1f 8b` (a server
already decompressed them), it parses them as plain JSON (T09).
- Shard: one object keyed by CVE ID, in number order, holding full records; rejected records are
  included so a room can say "rejected". `shardPath(id)` = `cve/{year}/{number // 500}.json.gz`
  (shared cases: `pipeline/tests/fixtures/shard-path-cases.json`).
- Index: `{"year", "fields": ["id","title","vendor","severity","kev","engine"], "rows": [[...]]}` (`engine` added in T12 for the Explore filters, in place in `schemaVersion` 1 because nothing had shipped yet, as in §16.8; once data is deployed, a format change bumps it), published
  records only, title cut to 100 characters, `vendor` null when none is named, `kev` 0/1. A year
  over 2.5 MB raw or 1 MB gzip is split into equal parts `{year}-1.json.gz`, `{year}-2.json.gz`, …;
  `meta.json.gz` `index` lists the files of each year.
- Vendor: `{"slug", "name", "cves": [ids]}`. A vendor whose file would be over the shard budget
  gets one file per CVE year, `vendor/{slug}/{year}.json.gz` (`{"slug", "name", "year", "cves"}`),
  and `vendor/{slug}.json.gz` becomes a small index: `{"slug", "name", "years": {"2024":
  {"count", "file"}}}`. Records that name no vendor get no vendor file.
- Lists: `kev.json.gz` (newest added first), `recent.json.gz` (100 newest published),
  `featured.json.gz` (from `pipeline/featured.txt`). `trends.json.gz`: per published year, totals
  per severity (and unscored), KEV count, top 10 CWEs, count per engine; plus KEV entries added
  per year.
- `meta.json.gz`: `schemaVersion`, `updated` (build date), totals, engine counts, source versions
  (CVE List release, KEV catalog, EPSS date, CWE version) and the index files.
- `cwe.json.gz` (T19, Analyst Lab): `{"version", "cwes": {"CWE-79": {"name", "kind", "status",
  "parents"}}}` from the MITRE CWE list: every weakness and grouping (views left out), names as
  plain text, view-1000 parents. The site loads it only for an Analyst Lab room that names a CWE
  (weakness name + same-family wrong answers). Added in place in `schemaVersion` 1 (nothing shipped yet).

**সাইজ বাজেট ও fallback (spike-এর পর, §16.2):** shard ও vendor ফাইল ≤ 2.5 MB raw / 0.8 MB gzip; index ফাইল ≤ 2.5 MB raw / 1 MB gzip (বড় বছর ভাগ করে, যেমন `/data/index/2026-1.json.gz`)। Raw বাজেট ফোনের memory রক্ষা করে, তাই gzip করার পরেও থাকছে। Validate ধাপে আসলে deploy হওয়া bytes (`.json.gz` ফাইলের stored size) 800 MB-এর বেশি হলে সতর্কতা, 900 MB-এর বেশি হলে ব্যর্থ।
1. **আগে থেকে gzip (T06 থেকে চালু, আর fallback নয়):** সব ডেটা ফাইল `.json.gz`, ব্রাউজারে `DecompressionStream` দিয়ে খোলা।
2. **সাইজ সীমা ছাড়ালে fallback:** shard ফাইলগুলো Cloudflare R2-এর বিনামূল্যের storage-এ সরানো; frontend-এ শুধু ডেটার base URL বদলাতে হবে।

## 7. Frontend

Frontend হবে Astro দিয়ে বানানো static সাইট; শুধু সার্চ, simulation আর প্রশ্নের বক্সের মতো interactive অংশ Preact-এ চলবে।

### 7.1 পেজ

| পেজ | URL | কী থাকবে | Phase |
| --- | --- | --- | --- |
| Home | `/` | বড় সার্চ বক্স, মোট/exploited/আজকের সংখ্যা, Featured Room, সদ্য exploited, learning path | 1 |
| Explore | `/explore` | Filter (সাল, severity, CWE, vendor, exploited, simulation আছে), ফলাফলের card | 1 |
| Room | `/room/CVE-2021-44228` | Task তালিকা, কাজের জায়গা, তথ্যের প্যানেল | 1 |
| Learning Paths | `/paths`, `/paths/web` | সাজানো room-এর তালিকা, progress | 2 |
| Concept Room | `/learn/sql-injection` | একটা দুর্বলতার ধরন গভীরভাবে | 2 |
| Vendor | `/vendor/{vendorSlug}` (যেমন `/vendor/apachesoftwarefoundation`) | সব CVE, exploited, সাল অনুযায়ী ছোট chart | 3 |
| Trends | `/trends` | সাল, severity, CWE, vendor অনুযায়ী chart | 3 |
| My Progress | `/me` | শেষ করা room, badge, streak, export/import | 2 |
| About | `/about` | কীভাবে কাজ করে, ডেটার উৎস, নীতিমালা | 1 |

**Room পেজের বিন্যাস (ডেস্কটপ)**

```
CVE-2021-44228 · Log4Shell   [Critical 10.0] [Exploited] [EPSS 97%] [Featured]
│ Tasks         │  Task 4: Simulation Lab                    │ Facts       │
│ ✓ 1 Overview  │  ┌─ fake app ─────┐ ┌─ fake terminal ──┐  │ Vendor      │
│ ✓ 2 Affected  │  │ Login: [____]   │ │ $ _              │  │ Versions    │
│ ● 3 How       │  └─────────────────┘ └──────────────────┘  │ Timeline    │
│ ○ 4 Lab       │  Q: [______________] [Submit] [Hint]       │ References  │
│ ○ 5 Detect    │                                            │             │
│ ○ 6 Fix       │                                            │             │
│ ████░░ 3/6    │                                            │             │
```

মোবাইলে Task তালিকা উপরে ভাঁজ করা থাকবে, Facts প্যানেল নিচে যাবে, আর নকল অ্যাপ ও terminal একটার নিচে আরেকটা আসবে।

### 7.2 Component

- Navbar (logo, Explore, Paths, Trends, সার্চ, progress), footer (ডেটার উৎসের উল্লেখ ও সর্বশেষ আপডেট)
- CveCard, SeverityBadge, KevBadge, EpssMeter, AutoRoom/Featured লেবেল
- TaskList, TaskPanel (accordion), ProgressBar
- QuestionBox (text, multiple choice, flag, spot-the-bug, সাজানো), HintButton
- **FakeTerminal** ও **FakeBrowser** — সব simulation এই দুটো দিয়ে বানানো
- CodeCompare (vulnerable বনাম fixed পাশাপাশি), Diagram, GlossaryTerm (hover-এ ব্যাখ্যা)
- SearchBox (MiniSearch, ব্রাউজারে), FilterPanel, Pagination

### 7.3 Design system

| উপাদান | সিদ্ধান্ত |
| --- | --- |
| Theme | ডিফল্ট dark, light mode বোতাম |
| Severity রঙ | Critical লাল, High কমলা, Medium হলুদ, Low নীল; সবসময় লেখাসহ |
| Font | Inter (লেখা), JetBrains Mono (code/terminal), Hind Siliguri (বাংলা, পরে) |
| Spacing | 4px-এর গুণিতক (Tailwind স্কেল) |
| Accessibility | WCAG AA কনট্রাস্ট, কীবোর্ড দিয়ে সব ব্যবহার, স্ক্রিন রিডারের লেবেল |
| Performance | Room পেজের প্রথম লোড < 200 KB JS; shard ফাইল gzip করা |

### 7.4 SEO

Featured Room, Concept Room আর KEV-এ থাকা সব CVE-র room build-এর সময় static HTML হিসেবে তৈরি হবে, যাতে Google সেগুলো index করতে পারে। বাকি Auto Room একটা সাধারণ পেজ থেকে ডেটা লোড করবে।

## 8. Simulation engine

প্রতিটা engine একটা কাল্পনিক অ্যাপের আচরণ নকল করে: ইনপুট নিয়ে আগে থেকে লেখা নিয়ম অনুযায়ী উত্তর দেয়। কোনো আসল কোড চলে না, কোনো নেটওয়ার্ক request যায় না।

### 8.1 Scenario ফাইলের ফরম্যাট

একটা scenario হলো একটা state machine: কোন অবস্থায় কোন ইনপুট কী দেখাবে আর কোন অবস্থায় নিয়ে যাবে।

```json
{
  "engine": "sqli",
  "app": {"name": "BookNook Library", "view": "login-form"},
  "states": {
    "start": {
      "rules": [
        {"match": {"field": "username", "pattern": "quote-breaks-query"},
         "show": "error-sql-syntax", "explain": "উদ্ধৃতি চিহ্ন query ভেঙে দিয়েছে", "goto": "found"},
        {"match": {"any": true}, "show": "login-failed"}
      ]
    },
    "found": {
      "rules": [
        {"match": {"field": "username", "pattern": "always-true"},
         "show": "logged-in-admin", "flag": "FLAG{...}", "goto": "done"}
      ]
    }
  },
  "fixedMode": {"toggle": true, "show": "login-failed", "explain": "Parameterized query ইনপুটকে শুধু ডেটা হিসেবে নেয়"}
}
```

- `pattern` হলো engine-এর ভেতরে লেখা নামকরা মিল (matcher), scenario-তে regex বা কোড থাকবে না।
- প্রতিটা lab-এ “**Fixed mode**” সুইচ থাকবে: একই ইনপুট ঠিক করা অ্যাপে কেন কাজ করে না, তা দেখাবে। এটাই শেখার মূল অংশ।
- Featured Room-এর scenario হাতে লেখা; Auto Room তার engine-এর ডিফল্ট scenario পায়, সাথে CVE-র product নাম আর বিবরণ বসানো।

### 8.2 Engine তালিকা

| Engine | দেখানো হয় | মূল CWE | UI | Phase |
| --- | --- | --- | --- | --- |
| SQL Injection | ইনপুট query-র অংশ হয়ে যায় | CWE-89 | FakeBrowser | 1 |
| Cross-site Scripting | ইনপুট পেজে কোড হিসেবে চলে | CWE-79 | FakeBrowser | 1 |
| Path Traversal | `../` দিয়ে অন্য ফাইল পড়া | CWE-22 | FakeBrowser + FakeTerminal | 1 |
| Command Injection | ইনপুট shell কমান্ডে যোগ হয় | CWE-78, 77 | FakeBrowser + FakeTerminal | 2 |
| Auth Bypass / IDOR | অনুমতি ছাড়া অন্যের ডেটা | CWE-287, 639, 862 | FakeBrowser | 2 |
| SSRF | সার্ভারকে দিয়ে ভেতরের ঠিকানায় request | CWE-918 | FakeBrowser | 3 |
| Deserialization / Injection | অবিশ্বাস্য ডেটা অবজেক্ট বা লুকআপ হয়ে যায় | CWE-502, 917 | FakeTerminal (log) | 3 |
| Buffer Overflow | মেমরির ঘর উপচে পাশের ডেটা বদলায় (ভিজ্যুয়ালাইজেশন) | CWE-787, 120, 125 | Memory view | 3 |
| Use-after-free | মুক্ত করা মেমরি আবার ব্যবহার (ভিজ্যুয়ালাইজেশন) | CWE-416 | Memory view | 4 |
| Log analysis (Defender) | Log থেকে আক্রমণের লাইন খোঁজা | সব | FakeTerminal | 2 |

CWE → engine ম্যাপিং একটা আলাদা ফাইলে (`engines/cwe-map.json`) থাকবে, যাতে CWE-র parent-child সম্পর্ক ধরে কভারেজ বাড়ানো যায়। Engine-এর ক্রম Data Spike-এর পর চূড়ান্ত (§16.1): MVP-তে SQL Injection, XSS, Path Traversal; Phase 2 শুরু হবে **Command Injection** দিয়ে (KEV-এ পরিকল্পিত engine-গুলোর মধ্যে সবচেয়ে বেশি)।

### 8.3 Engine না থাকলে

CWE নেই বা মিল পাওয়া যায়নি এমন CVE-র room-এ Lab task বদলে “**Analyst Lab**” থাকবে: CVSS vector ভাঙা, advisory পড়ে উত্তর খোঁজা, আর কোন সংস্করণে patch আছে তা বের করা। এতে প্রতিটা room-এই হাতে-কলমে কিছু করার থাকে, আর room-এ সৎভাবে লেখা থাকে যে এই ধরনের simulation এখনও নেই।

**Analyst Lab মূল অভিজ্ঞতা, fallback নয় (§16.7):** Data Spike অনুযায়ী প্রায় ১০টার মধ্যে ৭টা room-এ কোনো engine থাকবে না। তাই Analyst Lab MVP-র মূল কাজ, আর এর মান ও পরীক্ষা একটা engine-এর সমান হবে।

**Engine অনুমান (§16.6):** CVE-তে CWE না থাকলে বিবরণের স্পষ্ট keyword (যেমন "SQL injection", "cross-site scripting", "path traversal") থেকে engine অনুমান করা যায়। তখন room-এ লেখা থাকবে যে দুর্বলতার ধরন বিবরণ থেকে অনুমান করা।

### 8.4 নিরাপত্তার নিয়ম

- সব অ্যাপের নাম কাল্পনিক; আসল product-এর UI নকল করা হবে না।
- Simulation-এ শেখা ইনপুট শুধু ধারণা দেখায় (যেমন SQL-এ উদ্ধৃতি চিহ্ন); আসল CVE-এর বিরুদ্ধে কাজ করা payload, exploit কোড বা ধাপে ধাপে আক্রমণের নির্দেশ থাকবে না।
- Engine কখনো `fetch`, `eval` বা বাইরের কোনো ঠিকানা ব্যবহার করবে না; XSS ল্যাবে ব্যবহারকারীর ইনপুট কখনো আসল HTML হিসেবে চলবে না, শুধু ফলাফল নকল করে দেখানো হবে।

## 9. Learning and content

Content চার স্তরে সাজানো, যাতে একজন নতুন শিক্ষার্থী শূন্য থেকে যেকোনো CVE বোঝা পর্যন্ত যেতে পারে।

### 9.1 স্তর

| স্তর | কী | কে বানায় | MVP-তে কতটা |
| --- | --- | --- | --- |
| Level 0: Fundamentals | CVE, CVSS, CWE, KEV/EPSS, HTTP request-response, Linux terminal (simulation), advisory পড়া | হাতে লেখা | ৪টা (পরে ৮টা) |
| Level 1: Concept Room | একটা engine-এর দুর্বলতার ধরন গভীরভাবে | হাতে লেখা | ৩টা |
| Level 2: Featured Room | বিখ্যাত CVE-এর পুরো গল্প, timeline, বিশেষ scenario | হাতে লেখা | ৩টা |
| Level 3: Auto Room | বাকি সব CVE | ডেটা + template থেকে স্বয়ংক্রিয় | সব |

MVP-র প্রথম তিনটা Featured Room (Data Spike-এর পর চূড়ান্ত, §16.3): **CVE-2024-6670** (SQL Injection, Progress WhatsUp Gold), **CVE-2020-11023** (XSS, jQuery), **CVE-2021-41773** (Path Traversal, Apache HTTP Server) — প্রথম ৩টা engine-এর সাথে মিলে যায়। Log4Shell-এর মতো বড় নাম Phase 3-এ, যখন Deserialization engine আসবে।

### 9.2 Room-এর দুই template

**Featured Room:** 1 কী ঘটেছিল → 2 কারা আক্রান্ত → 3 কীভাবে কাজ করে (ডায়াগ্রাম + vulnerable/fixed কোড) → 4 Simulation Lab → 5 Timeline → 6 কীভাবে ধরা যায় → 7 কীভাবে ঠিক করা যায় → 8 Quiz

**Auto Room:** 1 সারসংক্ষেপ (অফিসিয়াল বিবরণ) → 2 কারা আক্রান্ত → 3 এই ধরনের দুর্বলতা (Concept Room-এর সংক্ষিপ্ত অংশ + লিংক) → 4 Simulation বা Analyst Lab → 5 সাধারণ ধরা ও ঠিক করার উপায় (CWE অনুযায়ী) → 6 অফিসিয়াল reference

অটো ক্রিয়ায় তৈরি প্রশ্ন শুধু সেই field থেকে আসবে যেগুলো নির্ভরযোগ্য (CVE ID, CWE, CVSS vector, KEV আছে কি না)। Version বা vendor-এর মতো অগোছালো field থেকে প্রশ্ন হবে না।

### 9.3 Learning path

| Path | দর্শক | Phase |
| --- | --- | --- |
| Beginner | একদম নতুন | 1 |
| Web Vulnerabilities | ছাত্র ও ডেভেলপার | 2 |
| Defender | SOC ও IT কর্মী | 2 |
| Auth ও Access | সবার জন্য | 3 |
| Exploited in the Wild | পেশাদার | 3 |
| Memory Bugs | উন্নত | 4 |

Path শুধু সুপারিশ করবে, কোনো room তালাবদ্ধ থাকবে না।

### 9.4 প্রশ্ন ও gamification

- প্রশ্নের ধরন: ছোট উত্তর, multiple choice, flag, spot-the-bug, ক্রমে সাজানো, log খোঁজা
- Easy/Medium/Hard অনুযায়ী পয়েন্ট; hint নিলে কিছু পয়েন্ট কাটা
- Badge, দৈনিক streak, "আজকের CVE"
- Path শেষ হলে ব্রাউজারে তৈরি “Completion” PDF; এটা যাচাইযোগ্য সার্টিফিকেট নয়, সেটা পরিষ্কার লেখা থাকবে

### 9.5 সহায়ক content

Glossary (hover-এ ব্যাখ্যা), প্রতি engine-এর প্রতিরক্ষা cheat sheet, আর Phase 3-এ “CVE of the Week” ব্লগ।

### 9.6 Content বানানোর প্রক্রিয়া

1. Room হলো `content/` ফোল্ডারে Markdown ফাইল, উপরে frontmatter-এ task ও প্রশ্ন
2. Claude খসড়া লেখে (Level 0, Concept, Featured)
3. আপনি রিভিউ চেকলিস্ট ধরে যাচাই করেন
4. Pull request merge হলে স্বয়ংক্রিয় deploy
5. পরে অন্যরাও pull request দিয়ে room যোগ করতে পারবে (`CONTRIBUTING.md`)

**রিভিউ চেকলিস্ট**

- [ ] প্রতিটা তথ্যের অফিসিয়াল উৎসের লিংক আছে
- [ ] প্রশ্নের উত্তর নির্ভুল ও একটাই
- [ ] ভাষা সহজ, অপরিচিত শব্দ glossary-তে
- [ ] আসল software-এর বিরুদ্ধে কাজ করা exploit বা payload নেই
- [ ] Simulation-এর অ্যাপের নাম কাল্পনিক
- [ ] "শুধু শেখার জন্য" ঘোষণা আছে

## 10. Security, legal and ethics

সাইটে কোনো চালু সার্ভার নেই, তাই মূল ঝুঁকি তিনটা: বাইরের ডেটা থেকে XSS, build pipeline-এর supply chain, আর content-এর অপব্যবহার।

| ঝুঁকি | প্রতিকার |
| --- | --- |
| CVE বিবরণে HTML/script (XSS) | Pipeline-এ HTML সরানো; frontend-এ সবসময় text হিসেবে render, কখনো `innerHTML` নয়; reference link শুধু `https://` |
| ক্ষতিকর script ইনজেকশন | কড়া Content Security Policy (`script-src 'self'`, inline script নেই) |
| GitHub Actions supply chain | Action গুলো commit SHA-তে pin, `permissions` ন্যূনতম, কোনো secret নেই |
| পুরোনো লাইব্রেরি | Dependabot + `npm audit` CI-তে |
| ভুল বা ভাঙা ডেটা deploy | Validate ধাপে schema ও সংখ্যার পরীক্ষা; ব্যর্থ হলে আগের সংস্করণ থাকে |
| Simulation থেকে আসল ক্ষতি | Engine-এ `fetch`/`eval` নিষিদ্ধ, lint rule দিয়ে যাচাই |

**আইনি ও ডেটার শর্ত**

- Footer ও About পেজে CVE Program, CISA KEV, FIRST EPSS আর MITRE CWE-এর উল্লেখ ও লিংক
- CVE-এর অফিসিয়াল বিবরণ হুবহু দেখানো হবে, নিজেদের লেখা ব্যাখ্যা আলাদা বোঝা যাবে
- Heartbleed-এর মতো বিখ্যাত লোগো বা vendor-এর লোগো ব্যবহার হবে না
- কোডের লাইসেন্স: MIT; content-এর: CC BY 4.0 (আমার সিদ্ধান্ত)
- সাইটে কোনো tracking cookie নেই; analytics লাগলে cookie-মুক্ত Cloudflare Web Analytics

**নীতিমালা**

- প্রতিটা room-এ: "শুধু শেখার জন্য। অনুমতি ছাড়া কারও সিস্টেমে চেষ্টা করা বেআইনি।"
- সাইটে আসল software-এর বিরুদ্ধে কাজ করা exploit, PoC কোড বা ধাপে ধাপে আক্রমণের নির্দেশ থাকবে না; পাবলিক PoC-এর লিংকও দেওয়া হবে না, শুধু অফিসিয়াল advisory ও patch
- কোনো vulnerability সাইটেই পাওয়া গেলে জানানোর জন্য `SECURITY.md` ও `/.well-known/security.txt`

**Known limitation (owner decision 2026-12-24):** exploit-detail pages are filtered by host
(T05 denylist) and by URL path on GitHub, GitLab, Bitbucket, huntr, HackerOne and Full Disclosure
(T05b). A write-up or PoC on a **personal blog** or any other site not in those rules is not
detected, because the pipeline decides by URL only and never fetches the page. Such links can
still appear among a CVE's references; the gap is accepted. Hand-written rooms link official
sources only.

## 11. Testing and quality

প্রতিটা pull request-এ CI চলবে; যেকোনো পরীক্ষা ব্যর্থ হলে merge বা deploy হবে না।

| অংশ | পরীক্ষা | টুল |
| --- | --- | --- |
| Data pipeline | আসল CVE record-এর ছোট নমুনা (fixture) দিয়ে normalize, clean, map; schema যাচাই | pytest, JSON Schema |
| Simulation engine | প্রতিটা scenario-এর সব state-এ পৌঁছানো যায়, flag পাওয়া যায়, Fixed mode-এ আক্রমণ ব্যর্থ হয় | Vitest |
| Component | QuestionBox, SearchBox, progress সংরক্ষণ | Vitest + Testing Library |
| পুরো flow | Home → সার্চ → Room → lab → উত্তর → progress | Playwright |
| Content | সব room-এর frontmatter সঠিক, ভাঙা লিংক নেই, প্রতিটা প্রশ্নের উত্তর আছে | নিজস্ব script |
| Accessibility | প্রধান পেজগুলোতে কোনো গুরুতর সমস্যা নেই | axe-core (Playwright-এ) |
| Performance | Room পেজের JS < 200 KB, Lighthouse ≥ 90 | Lighthouse CI |
| Security | CSP header, inline script নেই, engine-এ `fetch`/`eval` নেই | ESLint rule, header পরীক্ষা |

নতুন কোড test-first লেখা হবে: আগে ব্যর্থ হওয়া test, তারপর কোড।

## 12. Roadmap and MVP

প্রথম পাবলিক লঞ্চ হলো Phase 1 (MVP); তার আগে ১–২ দিনের Data Spike করা হবে, আর প্রতিটা phase শুরু হবে আগের gate পার হলে।

*Diagram: The MVP ships in Phase 1; each later phase waits for its gate (roadmap · 6 phases, 5 gates)*

Phases run in order, not to a time scale; diamonds are gates that must pass first\
Phase 0: Data Spike · 1 to 2 days, throwaway · Measure size, CWE coverage, vendor names, KEV and EPSS · Result: numbers that settle engine order and hosting\
Gate: numbers reviewed, design doc updated and approved\
Phase 1: MVP · first public launch · Pipeline, daily update, search, Auto Room for every CVE · 3 engines: SQL Injection, XSS, Path Traversal · 3 Featured Rooms, 4 fundamentals, Beginner path\
MVP done: tests pass, cost 0, a beginner finishes a room alone\
Phase 2: Learning · deeper learning · Command Injection, Auth Bypass, Log analysis engines · Concept Rooms, Web and Defender paths, badges, My Progress\
Gate: new engines tested, both paths complete\
Phase 3: Breadth · more coverage · SSRF, Deserialization, Buffer Overflow engines · Vendor and Trends pages, Log4Shell room, CVE of the Week\
Gate: pages fast (Lighthouse 90+), content reviewed\
Phase 4: Accounts, Bangla · still free · GitHub login, server-checked answers, leaderboard · Bangla UI and translated Featured Rooms\
Gate: money for a server is available\
Phase 5: VPS · optional, paid · Database and API (SQLite or PostgreSQL, FastAPI) · Real Docker labs, one per learner

সময়সীমা এখনও ঠিক হয়নি; আপনি সপ্তাহে কত সময় দিতে পারবেন তা জানলে প্রতিটা phase-এ তারিখ বসানো হবে।

**MVP শেষ হওয়ার শর্ত (Definition of Done)**

- [ ] সব প্রকাশিত CVE সার্চে পাওয়া যায় ও room হিসেবে খোলে
- [ ] ডেটা প্রতিদিন স্বয়ংক্রিয় আপডেট হয়; ব্যর্থ হলে email আসে
- [ ] SQL Injection, XSS, Path Traversal engine পরীক্ষিত, Fixed mode সহ
- [ ] ৩টা Featured Room, ৪টা fundamentals room, Beginner path রিভিউ চেকলিস্ট পার করেছে
- [ ] Engine না থাকা CVE-তে Analyst Lab কাজ করে
- [ ] Progress ব্রাউজারে সংরক্ষিত থাকে, export/import কাজ করে
- [ ] CI-র সব test পাস, Lighthouse ≥ 90, CSP চালু
- [ ] মাসিক খরচ ০ টাকা
- [ ] একজন নতুন শিক্ষার্থী সাহায্য ছাড়াই একটা Featured Room শেষ করেছে

## 13. Risks, open questions and the data spike

সবচেয়ে বড় ঝুঁকি হলো "সব CVE-র simulation" প্রতিশ্রুতি; প্রথম কয়েকটা engine সম্ভবত CVE-র ছোট একটা অংশই কভার করবে।

| ঝুঁকি | সম্ভাবনা | প্রভাব | প্রতিকার |
| --- | --- | --- | --- |
| Engine কভারেজ কম | বেশি | বেশি | Analyst Lab fallback; Data Spike দেখে engine-এর ক্রম |
| অগোছালো vendor/version ডেটা | বেশি | মাঝারি | Alias তালিকা; অগোছালো field থেকে প্রশ্ন নয় |
| GitHub Pages সাইজ সীমা | মাঝারি | বেশি | Field ছাঁটাই; দরকারে Cloudflare R2 |
| Auto Room একঘেয়ে, SEO-তে দুর্বল | বেশি | মাঝারি | Featured/KEV room static HTML; সৎ “Auto Room” লেবেল |
| ব্রাউজারে উত্তর যাচাই ভাঙা যায় | নিশ্চিত | কম (শেখার সাইট) | মেনে নেওয়া; leaderboard শুধু Phase 4-এ সার্ভার-যাচাই সহ |
| একজন রক্ষণাবেক্ষণকারী, সময় কম | মাঝারি | বেশি | সব স্বয়ংক্রিয়; ছোট MVP; community contribution |
| উৎসের ফরম্যাট বদলায় | কম | মাঝারি | Validate ধাপ ব্যর্থ হলে deploy বন্ধ, email সতর্কতা |

### Data Spike (১–২ দিন, ফেলে দেওয়ার মতো script)

আসল ডেটা নামিয়ে এই সংখ্যাগুলো মাপা হবে; এগুলোর উপর নির্ভর করে এই ডকুমেন্টের কয়েকটা সিদ্ধান্ত আপডেট হবে।

সম্পন্ন (2026-12-23); ফলাফল `docs/spike-report.md`-এ, সিদ্ধান্ত §16-এ।

- [x] মোট CVE ও প্রতি বছরের সংখ্যা; REJECTED কতগুলো
- [x] ছাঁটাই করা record-এ পুরো ডেটার সাইজ (gzip আগে ও পরে)
- [x] কত শতাংশ CVE-র CWE আছে; শীর্ষ ২০ CWE ও প্রথম ৩/৫/১০টা engine কত শতাংশ কভার করে
- [x] কত শতাংশ CVE-র CVSS score আছে (CNA বা ADP; CVE List-এ NVD score নেই)
- [x] Vendor নামের অগোছালো অবস্থা: অনন্য নাম কত, শীর্ষ ১০০ vendor-এর alias কত
- [x] KEV-এ কতগুলো, EPSS কতগুলোর আছে
- [x] প্রতিদিন গড়ে কতগুলো record নতুন বা বদলায়

### খোলা প্রশ্ন

- সাইটের নাম ও domain কী হবে? (শুরুতে `<username>.github.io` বিনামূল্যে)
- আপনি সপ্তাহে কত ঘণ্টা content রিভিউতে দিতে পারবেন?
- সাইটটা কি আপনার থিসিস বা গবেষণার অংশ হবে, নাকি শুধু portfolio?

## 14. Repository structure

একটা public GitHub repo-তে সব থাকবে; public হলে GitHub Actions বিনামূল্যে চলে।

```
cve-rooms/
├─ pipeline/              # Python: fetch, normalize, clean, map, generate, validate
│  ├─ sources/            # cvelist, kev, epss, cwe
│  ├─ vendor_aliases.yaml
│  └─ tests/fixtures/     # আসল CVE record-এর ছোট নমুনা
├─ engines/               # simulation engine (TypeScript)
│  ├─ core/               # state machine, matchers, flag
│  ├─ sqli/ xss/ traversal/ ...
│  └─ cwe-map.json
├─ content/
│  ├─ fundamentals/       # Level 0 (Markdown)
│  ├─ concepts/           # Level 1
│  ├─ featured/           # Level 2 + নিজস্ব scenario
│  ├─ templates/          # Auto Room template
│  ├─ paths/  glossary/
│  └─ i18n/en.json        # UI লেখা (পরে bn.json)
├─ site/                  # Astro + Preact + Tailwind
│  ├─ src/pages/ components/ layouts/ lib/
│  └─ tests/              # Vitest, Playwright
├─ docs/                  # এই design doc, লেখার নির্দেশিকা
├─ .github/workflows/     # ci.yml, daily-data.yml, deploy.yml
├─ CONTRIBUTING.md  SECURITY.md  LICENSE  README.md
```

## 15. Decisions from the first build review (2026-12-23)

Claude Code raised these points in its first session. These are the owner's decisions.

1. **File locations:** `CLAUDE.md` at the root; `DESIGN.md`, `PLAN.md` and `HOW-TO-RUN-WITH-CLAUDE-CODE.md` in `docs/`.
2. **npm test before T08:** a placeholder `site/package.json` whose test script prints a message and exits 0 is fine. T08 replaces it.
3. **CSP and Astro inline scripts:** no inline scripts. Put the theme script in a small external file (e.g. `/theme.js`) loaded in `<head>` without `defer`, so there is no theme flash. Configure Astro so it does not inline scripts (e.g. `vite.build.assetsInlineLimit: 0`, and check the built HTML in a test). If Astro still must inline something, use CSP `sha256-` hashes generated at build time, never `'unsafe-inline'`.
   GitHub Pages cannot send headers, so CSP is a `<meta>` tag and `frame-ancestors` cannot be enforced. This is accepted; note it in `SECURITY.md`.
4. **Room URLs on GitHub Pages (T13):** every room link uses one URL shape: `/room/CVE-YYYY-NNNN/`. Featured, Concept and KEV rooms are pre-rendered at that path. For every other CVE, `404.html` reads the path, and if it is a valid CVE ID it renders the Auto Room client-side; otherwise it shows a normal "not found" page. The HTTP status for those Auto Rooms is 404, which is acceptable because they are not meant to be indexed.
5. **Hashed answers (T14):** known and accepted. Hashing only stops a casual look; Auto Room answers can be guessed or read from the CVE data. This is a learning site, so it is fine. No leaderboard or certificate claims anything until Phase 4 adds server-checked answers.
6. **`engines/cwe-map.json` (T06):** this is hand-maintained source, committed to git, owned by the engines track. The pipeline only reads it (and may use CWE parent relations as a fallback at build time). The pipeline never writes into `engines/`.
7. **Spike (T01):** also check the GitHub Pages deploy artifact size limit and build time, not only the 1 GB published-site limit.
8. **Copyright line:** "CVEpiC contributors" is fine for now.

## 16. Decisions from the data spike review (2026-12-23)

The owner reviewed `docs/spike-report.md` (data of 2026-12-23). Key numbers: 452,778 CVE records;
trimmed data 550 MB raw / 107 MB gzip; 43.8% of published CVEs have no CWE; the three MVP engines
cover 13.2% of published CVEs (31.6% for all nine planned engines).

1. **Engine order:** MVP = SQL Injection, XSS, Path Traversal. Phase 2 starts with **Command Injection**
   (the largest exploited class among the planned engines in KEV), then the rest of Phase 2.
2. **Hosting:** GitHub Pages for the MVP.
   - Size budgets (T06): shard and vendor files ≤ 2.5 MB raw / 0.8 MB gzip; index file ≤ 2.5 MB
     raw / 1 MB gzip, so large years are split into parts (e.g. `/data/index/2026-1.json.gz`), loaded newest
     first. Shards hold 500 CVE numbers each (owner decision at T06, after a 1,000-number shard
     of 2020 Microsoft records went over the raw budget).
   - Validation (T07): warn when the bytes actually deployed are over 800 MB; fail over 900 MB
     (decimal MB). Every file is checked against its schema in `pipeline/schema/`; the record
     count may not drop more than 0.5% below the last validated run (`.cache/last-count.json`).
   - Daily workflow (T07): `.github/workflows/daily-data.yml` runs at 03:17 UTC and by hand.
   - **Pre-gzipped JSON is used from the start** (owner decision at T06, no longer a fallback):
     every data file is `.json.gz`, decompressed in the browser with `DecompressionStream`, or
     parsed as plain JSON if the bytes do not start with the gzip magic `1f 8b`. GitHub Pages
     counts files at stored size, so this cuts the data's share of the 1 GB limit by about 6×.
     The raw budgets stay: they protect phone memory.
   - When the size limit is reached, the fallback is to move the shard files to Cloudflare R2
     (free tier); the site only changes `DATA_BASE_URL`.
3. **Featured Rooms (MVP):** CVE-2024-6670 (SQL Injection, Progress WhatsUp Gold),
   CVE-2020-11023 (XSS, jQuery), CVE-2021-41773 (Path Traversal, Apache HTTP Server).
4. **Exploit references:** the pipeline (T05) drops every reference tagged `exploit` and every link to a
   known exploit/PoC hosting site, using a small, tested denylist. The site never shows them.
   T05b also drops exploit-detail pages on hosts that carry official notices too, by URL path only
   (`pipeline/exploit_paths.yaml`, no network): huntr bounties, HackerOne reports, Full Disclosure,
   raw GitHub files, repositories whose name says poc/exploit or is a CVE ID (e.g. `CVE-2021-24807`:
   every link, even issues and commits), and on `github.com`, `gitlab.com` and `bitbucket.org` every
   link except the kept page types listed per site in that file (GitHub: advisories, issues, pull
   requests, commits, compares, releases, repository security advisories; GitLab: issues, work
   items, merge requests, commits, tags, releases; Bitbucket: issues, pull requests, commits).
   `securitylab.github.com` advisories are kept. Known gap: see §10.
5. **CVSS:** no NVD as a fifth source for now. Show the CNA score, else the ADP score, else "Not scored".
6. **Inferred engine:** a CVE with no usable CWE may get an engine inferred from clear keywords in its
   description (e.g. "SQL injection", "cross-site scripting", "path traversal"). Each record stores
   `engineSource` = `"cwe"` | `"cwe-parent"` | `"inferred"` (null when there is no engine). A room whose
   type was inferred says so. False positives are tested; coverage before and after is reported in T06.
7. **Analyst Lab is core MVP work,** not a fallback: it is the main experience for about 7 in 10 rooms,
   so its ticket (T19) has acceptance criteria as strong as an engine ticket's.
8. **CWE sources** (decided after T02): use the CNA's CWEs first; if the CNA gives none, use the ADP
   (CISA) CWEs. Each record stores `cweSource` = `"cna"` | `"adp"` (null when `cwe` is empty).
   The engine is then chosen from those CWEs, else a CWE parent, else keyword inference (§16.6).
   Added to `schemaVersion` 1 in place, because nothing had shipped yet.
   The spike counted coverage from CNA CWEs only; T06 reports coverage in three steps
   (CNA only, + ADP, + inferred).
9. **MOVEit (CVE-2023-34362)** is a Featured Room candidate for **Phase 2**. Its CNA record has no
   CWE, but CISA's ADP container gives CWE-89, so it now maps to the SQL Injection engine.
