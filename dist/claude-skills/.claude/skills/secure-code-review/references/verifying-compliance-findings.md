# Verifying a compliance finding

Read this when a review has flagged a compliance gap — a missing control under
PCI DSS, HIPAA, SOC 2, ISO 27001, or GDPR — and you need to know whether the
control is genuinely absent. `references/verifying-findings.md` covers technical
findings; this covers the clause-shaped ones.

Compliance frameworks — PCI DSS, HIPAA, SOC 2, ISO 27001, GDPR — prescribe
controls but do not tell developers what code to write. That gap is where flagged
findings come from, and it is also why many of them are wrong: the clause may
already be satisfied by something the reviewer did not look at.

## 1. Confirm the gap is real — map to a clause, then find the evidence

Start by tying the finding to one specific clause: a SOC 2 CC-series criterion, a
PCI DSS requirement, a HIPAA Security Rule safeguard, a GDPR article. A finding
you cannot tie to a clause may still be a genuine security bug, but it is not a
compliance gap and it belongs in another skill's lane.

Then go looking for the technical evidence that the control exists:

| Control | Evidence to check | Real gap | False positive |
|---|---|---|---|
| **Encryption** | Encryption-at-rest enabled on the live store, and in transit | Absent | An existing managed-encryption layer already satisfies the clause |
| **Audit logging** | An entry is emitted for the security-relevant action — login, permission change, data export, admin operation | Nothing recorded | Recorded, with the sensitive payload correctly left out |
| **Access control** | MFA enforced on the access path | Not enforced | Enforced upstream, or the path sits behind network segmentation |
| **Data classification** | PII / PHI / PCI tags present on the data-handling module | Untagged | Tagged, or the data is clearly fake fixture data |
| **PCI scope** | Card data confined to clearly-named modules or a tokenization service | Card data handled in general utility code | A compliant tokenization service holds it |
| **Retention / erasure** | The retention or erasure job is scheduled **and running** | Never runs | Runs on schedule |

**Configured is not the same as working, and only the second is evidence.**
Retention is the clearest case: a job that is *scheduled* looks compliant in every
configuration file and still produces nothing, because nobody checked that it has
ever executed. Apply the same split to every row above — prefer the observation
(a log entry that exists, a run that happened, a request that was refused) over
the setting that is supposed to produce it. An auditor will ask for the former.

Before writing the gap up, check for a compensating control. Tokenization,
network segmentation and an existing managed-encryption layer all satisfy clauses
that the code itself appears to ignore.

> Evidence means recording that the control fired — not the data it fired on.
> Never paste PII, PHI or card data into a ticket, a screenshot or a test
> fixture. Fixtures use obviously fake values (`555-0100`,
> `4111-1111-1111-1111`, `John Doe`).

## 2. Remediate, then lock it with an automated control test

Unit or integration is the developer's call. Write the check as compliance-as-code
so the control is verified continuously rather than rediscovered at the next
audit, and assert both directions:

| Input | Expected |
|---|---|
| A fixture with the encryption flag off | Check fails |
| A sensitive action that emits no audit entry | Check fails |
| A data-handling module with no classification tag | Check fails |
| A missing or never-executed retention policy | Check fails |
| The compliant baseline — flags set, entry emitted, tags present, job running | Check passes |

The passing baseline is the half people skip. A control test that only asserts the
failure path is satisfied by a check that rejects everything, which reports a
green control while telling you nothing about the system.

Commit it to CI so the control cannot be silently dropped between audits.
