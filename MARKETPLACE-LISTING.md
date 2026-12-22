# Atlassian Marketplace Listing Copy — Jira Permission & Workflow Drift Auditor

## Title
**Permission & Workflow Drift Auditor for ISO 27001 & SOC 2**

## Tagline (Short Summary)
Detect anonymous permissions, RBAC bypasses, and workflow drift in Jira Cloud. Generate SHA-256 signed ISO 27001 / SOC 2 evidence packets with zero external data egress.

## Key Value Propositions (Copy-Paste Description)
Preparing for an **ISO 27001**, **SOC 2 Type II**, or internal security audit? Manually exporting Jira permission schemes, hunting for direct user grants, and tracking silent workflow edits takes days every quarter.

**Permission & Workflow Drift Auditor** runs natively inside Atlassian Forge so your configuration data **never leaves Atlassian Cloud** (no external servers, no `fetch` egress, zero third-party data processors).

### What It Audits Automatically
- **Critical & High Exposure Detection:** Flags `anyone` public access, wildcard `applicationRole` grants on sensitive permissions (`ADMINISTER_PROJECTS`, `DELETE_ISSUES`, etc.), broad default groups (`jira-software-users`, `site-users`) with admin rights, and direct single-user grants bypassing RBAC.
- **Workflow Governance Checks:** Surfaces unpublished workflow drafts and unmapped default `jira` workflows.
- **Baseline Drift Monitoring:** Approve your reviewed configuration as a golden baseline. Daily scheduled scans compare permission schemes, grants, workflow mappings, and project assignments to alert you on unauthorized drift.
- **Audit-Ready Evidence Packets:** Export structured **Markdown** packets or formula-injection-safe **CSV** files stamped with a deterministic **SHA-256 integrity hash**.
- **Built for Enterprise Security Teams:** Read-only Jira scopes, Forge Key-Value Store (`@forge/kvs`), and native UI Kit rendering (`@forge/react`).

## Categories & Keywords
- **Categories:** Admin tools, Security, Compliance & Audit, Monitoring
- **Search Keywords:** `ISO 27001`, `SOC 2`, `permission audit`, `workflow drift`, `RBAC`, `compliance`, `access review`, `governance`, `security posture`, `Jira audit`

## Recommended Pricing (Paid via Atlassian)
- **Up to 10 users:** Free (drives reviews & organic Marketplace installs)
- **11–100 users:** `$49 / month` (or `$490 / year`)
- **101–250 users:** `$119 / month` (or `$1,190 / year`)
- **251–1,000 users:** `$249 / month` (or `$2,490 / year`)

## Payout & Commission Checklist (Turkey)
1. **Atlassian Marketplace Commission:** **0%** revenue share on your first **$1,000,000** in lifetime Marketplace sales (verify current Marketplace Partner terms upon submission).
2. **Enrolment:** Register as a Marketplace Partner at [https://developer.atlassian.com/platform/marketplace/](https://developer.atlassian.com/platform/marketplace/) and enable **Paid via Atlassian**.
3. **Payout Method:** Set up **Payoneer** (USD receiving account) or direct **SWIFT** bank transfer in the Vendor Billing & Banking portal.
4. **Tax Profile:** Submit **W-8BEN** (individual) or **W-8BEN-E** (company) electronically inside the Partner Portal so US withholding rules are handled cleanly.
5. **Pre-Submission Requirements:**
   - Upload app icon (`144×144` PNG) and 3 UI screenshots (Findings table, Drift Delta, Compliance Export).
   - Provide a Privacy Policy & Support URL (free GitHub Pages / repo README works cleanly to start).
   - Attach Marketplace security self-assessment noting **zero external egress / Runs on Atlassian Forge**.
