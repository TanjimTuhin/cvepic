---
format: 1
id: reading-a-cvss-score
type: fundamentals
title: Reading a CVSS score
summary: Learn what a CVSS score is, what the 0 to 10 scale and its severity names mean, how to read a vector string, and what a score cannot tell you.
difficulty: easy
sources:
  - title: FIRST — Common Vulnerability Scoring System (CVSS)
    url: https://www.first.org/cvss/
  - title: FIRST — CVSS v4.0 Specification Document
    url: https://www.first.org/cvss/v4.0/specification-document
  - title: FIRST — CVSS v3.1 Specification Document
    url: https://www.first.org/cvss/v3.1/specification-document
tasks:
  - id: what-it-is
    title: What CVSS is
  - id: the-scale
    title: The 0 to 10 scale
    questions:
      - id: max-score
        kind: text
        prompt: What is the highest possible CVSS score?
        hint: The scale starts at 0.0.
        salt: 4295cb02354f479eadaf623ad55a165c
        answers:
          - 937b781456340f1ce67b088792a4761598289fdd6c052734015cb241ebde9618
          - dfaee527560ccc68a922ca401ceebc509827a8e37afe95df5f9e71c55be0c037
      - id: high
        kind: choice
        prompt: A vulnerability has a CVSS score of 7.5. Which severity rating is that?
        hint: Find the range from 7.0 to 8.9 in the table.
        salt: 081dc8abde6766bcf7fd5f40058f002e
        answers:
          - 7a7ab765cf7cffbf4f594054e524da668fec07c6a1dd68bdc629e00dee56226f
        options:
          - value: choice-1
            label: Low
          - value: choice-2
            label: Medium
          - value: choice-3
            label: High
          - value: choice-4
            label: Critical
  - id: the-vector
    title: The vector string
    questions:
      - id: av-network
        kind: choice
        prompt: In a CVSS vector, what does AV:N mean?
        hint: AV is the Attack Vector. N is the widest reach.
        salt: c0dd7ef97876c60787ccaa1fe16ab49a
        answers:
          - d4355d914556b53427e11f80e930c260a0d3662663d14e7f1f9600af260e944d
        options:
          - value: choice-1
            label: The attacker can reach it over a network
          - value: choice-2
            label: The attacker needs to touch the device
          - value: choice-3
            label: The attacker must already be logged in on the machine
          - value: choice-4
            label: Nobody can attack it
      - id: pr-none
        kind: choice
        prompt: In a CVSS vector, what does PR:N mean?
        hint: PR is Privileges Required.
        salt: ed39c5a0bbaf213af65bcb27f98afaf1
        answers:
          - 9ae96311701ce12d88dc3980256335adc553578a4f316ff151bf9679807cda11
        options:
          - value: choice-1
            label: The attacker needs no account or privileges first
          - value: choice-2
            label: The attacker needs an administrator account
          - value: choice-3
            label: A user must click a link
  - id: limits
    title: What a score does not tell you
    questions:
      - id: severity-not-risk
        kind: choice
        prompt: What does a CVSS Base score measure?
        hint: The specification says the Base score reflects one thing, and risk needs more information.
        salt: e739f5ed0bdcb83f61d4c05101e2e822
        answers:
          - 38bbffb0e1134e4f551e345bb66a3fcfbc3f7182f19d316671ac7e57452b3d3a
        options:
          - value: choice-1
            label: The chance that attackers will use the vulnerability soon
          - value: choice-2
            label: How severe the vulnerability is
          - value: choice-3
            label: The exact risk to your own organization
---

Many CVE Records come with a number such as **9.8** and a word such as **Critical**. This room
explains where that number comes from and how to read it, step by step.

## What CVSS is

**CVSS** stands for Common Vulnerability Scoring System. It is a published standard for
describing the main features of a vulnerability and giving it a number that shows how severe
it is ([FIRST CVSS page](https://www.first.org/cvss/)).
CVSS is owned and managed by **FIRST**, the Forum of Incident Response and Security Teams
([CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document)).

There are several versions. The newest is **CVSS v4.0**; many records still use **v3.1**
([CVSS v4.0 specification](https://www.first.org/cvss/v4.0/specification-document),
[CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document)).

On CVEpiC, a room shows the score that the CNA (the organization that wrote the CVE Record)
gave, when the record has one.

## The 0 to 10 scale

A CVSS score is a number from **0.0** to **10.0**. Higher means more severe. Both v3.1 and v4.0
turn the number into a severity rating like this
([CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document),
[CVSS v4.0 specification](https://www.first.org/cvss/v4.0/specification-document)):

- **None**: 0.0
- **Low**: 0.1 to 3.9
- **Medium**: 4.0 to 6.9
- **High**: 7.0 to 8.9
- **Critical**: 9.0 to 10.0

## The vector string

The score is calculated from a set of answers called **metrics**. The **vector string** writes
those answers down in a short form. Here is a CVSS v3.1 example:

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
```

Each part is `metric:value`. Some of the base metrics in v3.1
([CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document)):

- `AV` **Attack Vector**: how the attacker reaches the weak spot. `N` Network, `A` Adjacent
  (same local network), `L` Local, `P` Physical.
- `AC` **Attack Complexity**: `L` Low or `H` High.
- `PR` **Privileges Required**: what access the attacker needs first. `N` None, `L` Low, `H` High.
- `UI` **User Interaction**: `N` None, or `R` Required (a user must do something, such as click).
- `C`, `I`, `A`: the impact on **Confidentiality** (secrets), **Integrity** (changing data)
  and **Availability** (keeping the system running). Each is `H` High, `L` Low or `N` None.

So the example says: reachable over the network, easy, no account needed, no user action
needed, and high impact on all three. CVSS v4.0 vectors start with `CVSS:4.0/` and use some
different metrics, but they are read the same way
([CVSS v4.0 specification](https://www.first.org/cvss/v4.0/specification-document)).

## What a score does not tell you

A CVSS Base score measures how **severe** a vulnerability is. The v4.0 specification says that
users should add more information to the Base score before they use it to judge **risk**
([CVSS v4.0 specification](https://www.first.org/cvss/v4.0/specification-document)).
For example, it does not say whether attackers are using the vulnerability right now.

Two other public sources help with that question: the CISA KEV catalog and EPSS. You learn about
them in [KEV and EPSS](kev-and-epss.md). Next, learn what kind of mistake causes a
vulnerability: [CWE and weakness types](cwe-and-weakness-types.md).
