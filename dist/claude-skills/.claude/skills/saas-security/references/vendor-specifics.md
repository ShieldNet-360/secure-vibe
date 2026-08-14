# Vendor lookup tables

Read this when you are wiring a specific SaaS platform and need its header name,
hostname, scope, or auth mechanism. The rules in SKILL.md are the same for every
vendor; only these values differ.

## Webhook signature headers

Every one of these is verified the same way — signature **and** timestamp window
(default 5 minutes), checked **before the body is parsed**. Only the header name
changes.

| Platform | Header |
|---|---|
| Slack | `X-Slack-Signature` |
| Calendly V2 | `Calendly-Webhook-Signature` |
| HubSpot v3 | `X-HubSpot-Signature-v3` |
| Lark / Feishu | `X-Lark-Signature` |
| Zoom | Verification token |
| Microsoft Teams | Outgoing-webhook HMAC |
| Notion | Verification token |
| Stripe-style platforms | Vendor-documented HMAC header |

## Production hostnames to pin

Reject responses from anything not on this list for the vendor in question — that
is what catches DNS takeover and account-takeover proxy attempts.

| Platform | Hostname |
|---|---|
| Atlassian | `api.atlassian.com` |
| HubSpot | `api.hubapi.com` |
| Calendly | `api.calendly.com` |
| Zoom | `*.zoom.us` |
| Slack | `slack.com/api` |
| Microsoft 365 | `graph.microsoft.com` |
| BambooHR | `api.bamboohr.com` |
| Workday | `wd*.myworkday.com` |
| Salesforce | `*.salesforce.com`, `*.force.com` |
| Notion | `api.notion.com` |
| Lark / Feishu | `open.larksuite.com`, `open.feishu.cn` |
| NetSuite | `*.netsuite.com` |

## Least-privilege scopes

| Platform | Avoid | Prefer |
|---|---|---|
| Salesforce Connected Apps | `full`, `refresh_token` unless required | The narrowest object scopes you call |
| Slack bot tokens | Requesting the full scope catalogue | Only the scopes you actually call |
| Google Workspace OAuth | `admin.directory.user` when you do not write | `.../auth/admin.directory.user.readonly` |
| Google Workspace OAuth | `https://www.googleapis.com/auth/admin` (super admin) outside a tightly-controlled IT-owned automation | `admin.directory.*.readonly` |
| HubSpot Private Apps | Ticking scope boxes speculatively | Only the boxes you call |

## Per-vendor auth mechanism

| Platform | Preferred | Notes |
|---|---|---|
| Google Workspace | Workload Identity Federation where supported | Rotate domain-wide delegation service-account keys ≤ 90 days; audit `Admin SDK` calls in Admin Console → Reports |
| Atlassian (Jira / Confluence) | OAuth 2.0 (3LO) or Atlassian Connect with `actAsAccountId` | Fall back to user-bound API tokens only for personal automation; rotate those ≤ 90 days |
| NetSuite | OAuth 2.0, or TBA with a dedicated integration record | Never the user/password login flow for system integrations |
| BambooHR / Workday / NetSuite | — | HRIS/ERP class: treat every bulk employee or PII export as a DLP boundary |

## Token prefixes attackers scan for

These formats are mass-scanned on public GitHub, npm, PyPI and Docker Hub within
minutes of a push. A leaked one is compromised before you notice.

`xoxb-` · `xapp-` · `jira_pat_` · `pat-na` · `ya29.` · `1//` · `sk_live_`

## OAuth-based platforms

The refresh-token rules in SKILL.md apply to all of these: Google Workspace,
Microsoft 365, Slack, Atlassian Cloud, HubSpot, Zoom, Notion, Lark, Calendly,
NetSuite (OAuth 2.0), Salesforce Connected Apps.

## Third-party code that runs with elevated privileges

Salesforce Apex · NetSuite SuiteScript · Workday Studio · Jira ScriptRunner.

None of these should be installed from a third party without a security review —
they are a recurring SaaS supply-chain vector, including the Salesforce-via-
AppExchange account-takeover patterns Salesforce Security documented in 2024.

## Sandbox and example tokens

Vendor docs ship tokens that match the detection regexes on purpose. Slack
`xoxb-XXXXXXX-XXXXXXXX`, Stripe `sk_test_…`, Calendly `eyJ…example…`. They carry
literal `EXAMPLE` / `XXX` / `test` markers in the surrounding context — that
context is the signal, not the prefix.
