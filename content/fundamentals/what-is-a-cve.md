---
format: 1
id: what-is-a-cve
type: fundamentals
title: What is a CVE?
summary: Learn what a CVE ID is, how to read one, who gives them out, and what a CVE Record holds.
difficulty: easy
sources:
  - title: CVE Program — Overview
    url: https://www.cve.org/About/Overview
  - title: CVE Program — Process (how a CVE Record is made)
    url: https://www.cve.org/About/Process
  - title: CVE Program — CVE Numbering Authorities (CNAs)
    url: https://www.cve.org/ProgramOrganization/CNAs
  - title: CVE Program — Frequently Asked Questions
    url: https://www.cve.org/ResourcesSupport/FAQs
  - title: CVE Program — Glossary
    url: https://www.cve.org/ResourcesSupport/Glossary
  - title: CVE-2021-41773 (an example CVE Record)
    url: https://www.cve.org/CVERecord?id=CVE-2021-41773
tasks:
  - id: what-it-is
    title: What a CVE is
    questions:
      - id: names
        kind: choice
        prompt: What does one CVE ID name?
        hint: Think of a label for one problem, not a group of problems.
        salt: 94154c6e6e2d486ecf52f914b4e72582
        answers:
          - e195f086caf008d56639be407c8cfe32e947f63408bc5ae27ad4ede2cc2a2d32
        options:
          - value: choice-1
            label: A type of weakness, such as SQL Injection
          - value: choice-2
            label: One specific, publicly known vulnerability
          - value: choice-3
            label: A company that makes software
          - value: choice-4
            label: A severity score from 0 to 10
  - id: reading-an-id
    title: Reading a CVE ID
    questions:
      - id: year
        kind: text
        prompt: What is the year part of the ID CVE-2021-41773?
        hint: It is the four digits right after "CVE-".
        salt: 4e788eda8d0e0c8a5dfbb478fe531d59
        answers:
          - ab361f5145ad34654297bd6952b447eb42fdece8b544f572bd3cc7a94fd3ecc9
      - id: year-meaning
        kind: choice
        prompt: What does the year part of a CVE ID tell you?
        hint: The FAQ says it is not about when the problem was discovered.
        salt: b9e6e715712a18e9162cd50fe02384d6
        answers:
          - 8eb0f0b6938179c616fd1ada55668b5f3f15994330a369bb9e80f85e1ccfad67
        options:
          - value: choice-1
            label: The year the bug was discovered
          - value: choice-2
            label: The year the ID was reserved or the vulnerability was made public
          - value: choice-3
            label: The year the software was first released
  - id: who-assigns
    title: Who gives out CVE IDs
    questions:
      - id: cna
        kind: text
        prompt: What is the short name for an organization that may assign CVE IDs and publish CVE Records?
        hint: Three letters. The N stands for "Numbering".
        salt: 10de6759f9f285e496d19e4caed3d60f
        answers:
          - 2480cef6411a6ed5531f9821d22092a83a8a5e5b5e92653b181980b7bc06131c
          - ac96b34bfd30a7819368b651464f5d8f86975b13ec821c218ccab1784fe4dfb3
          - b7cb547a953e36f1e88e608eb220b378164bf44a53338c88d56316b14206c22e
          - b6be73595b06161c4e385e64256e44b4bb8bd489daadfaea5ee7ebcbb3ac4abe
  - id: the-record
    title: The CVE Record
    questions:
      - id: rejected
        kind: choice
        prompt: A CVE ID that should not be used (for example, because it was a duplicate) gets which state?
        hint: Look up the three states in the CVE Program glossary.
        salt: b49fd0ca420834149dd5c4b1f7676b95
        answers:
          - b6e6ff419bb3d3c3dd7a350646bc7463b984101458f79b1cbf888cefee1c5fe6
        options:
          - value: choice-1
            label: Reserved
          - value: choice-2
            label: Published
          - value: choice-3
            label: Rejected
---

Every week, people find security problems in software. To talk about the same problem without
mixing it up with another one, the security world gives each known problem its own name: a
**CVE ID**. This room explains what that name means and where it comes from.

## What a CVE is

A **vulnerability** is a mistake in software or hardware that an attacker could use to cause
harm, for example to read data they should not see.

The CVE Program's mission is to identify, define and catalog publicly disclosed cybersecurity
vulnerabilities ([CVE Program overview](https://www.cve.org/About/Overview)).
Each vulnerability in that catalog gets **one CVE ID** and **one CVE Record**.

So a CVE ID is a label for **one specific problem**, in specific products. It is not a type of
problem: types of weakness have their own list, CWE. You learn about CWE in the room
[CWE and weakness types](cwe-and-weakness-types.md).

## Reading a CVE ID

A CVE ID looks like this: `CVE-2021-41773`. It has three parts:

1. The letters `CVE`.
2. A year, here `2021`.
3. A sequence number, here `41773`. It has four or more digits.

The year is the year the ID was reserved or the year the vulnerability was made public. It does
**not** tell you when the problem was discovered
([CVE Program FAQs](https://www.cve.org/ResourcesSupport/FAQs)).

You can look up any CVE ID on the official CVE site, for example
[CVE-2021-41773](https://www.cve.org/CVERecord?id=CVE-2021-41773). On CVEpiC, the same ID has
its own room: [CVE-2021-41773 room](/room/CVE-2021-41773/).

## Who gives out CVE IDs

CVE IDs are assigned by **CVE Numbering Authorities**, or **CNAs**. A CNA is an organization
that the CVE Program has allowed to assign CVE IDs and publish CVE Records, usually for its own
products or for a certain area. Many software companies, research groups and national security
teams are CNAs
([CVE Numbering Authorities](https://www.cve.org/ProgramOrganization/CNAs)).

The CNA also fills in the CVE Record, including its official **description** of the problem
([CVE Program process](https://www.cve.org/About/Process)).

## The CVE Record

A CVE Record is the official entry for one CVE ID. It holds the ID, a description, the affected
products and versions, and **references**: links to advisories and fixes
([CVE Program process](https://www.cve.org/About/Process)).

A CVE ID is always in one of three states
([CVE Program glossary](https://www.cve.org/ResourcesSupport/Glossary)):

- **Reserved**: the ID is set aside, but the details are not public yet.
- **Published**: the record is public, with its details.
- **Rejected**: the ID should not be used, for example because it was a duplicate.

Next, learn how to read the severity score that many records carry:
[Reading a CVSS score](reading-a-cvss-score.md). To find more CVEs, try [Explore](/explore/).
