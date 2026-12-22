# Jira Permission & Workflow Drift Auditor (Atlassian Forge)

ISO 27001 / SOC 2 ready permission and workflow drift auditor built on **Atlassian Forge** with zero external network egress (**Runs on Atlassian** eligible).

## Features
- **7 ISO 27001 / SOC 2 Risk Rules** (`src/core/riskRules.js`):
  1. `PERM_PUBLIC_ANONYMOUS` (`CRITICAL`) — Anonymous `anyone` access grants
  2. `PERM_ANY_LOGGED_IN_SENSITIVE` (`HIGH`) — Wildcard `applicationRole` on sensitive permissions
  3. `PERM_BROAD_GROUP_ADMIN` (`HIGH`) — Broad default groups granted `ADMINISTER_PROJECTS` or `DELETE_ISSUES`
  4. `PERM_SINGLE_USER_DIRECT_GRANT` (`MEDIUM`) — Direct user grants bypassing RBAC roles/groups
  5. `WORKFLOW_DRAFT_UNPUBLISHED` (`MEDIUM`) — Unpublished workflow scheme drafts
  6. `WORKFLOW_DEFAULT_UNMAPPED` (`LOW`) — Default `jira` workflow with zero issue-type mappings
  7. `AUDIT_PRIVILEGE_MUTATION_RECENT` (`HIGH` / `MEDIUM`) — Security-relevant Jira audit log changes
- **Deterministic Drift Engine** (`src/core/driftEngine.js`): Canonical snapshot normalization and baseline vs. current diff across permission schemes, permission grants, workflow schemes, draft states, issue-type mappings, and project scheme assignments.
- **Compliance Evidence Export** (`src/core/evidenceExport.js`): Markdown evidence packet and RFC 4180 formula-injection-safe CSV export with a deterministic **SHA-256 integrity hash**.
- **Native Forge UI Kit Dashboard** (`src/frontend/index.jsx`): Admin page (`jira:adminPage`) with Risk Findings, Configuration Drift, Scan History (latest 30 scans), and Compliance Export tabs.
- **Daily Scheduled Scan & Marketplace Licensing**: `scheduledTrigger` (`interval: day`, `appIsLicensed: true`) with `@forge/api` license gating (`src/utils/license.js`).

## Local Verification (Offline)
Run the unit test suite with Node 22+ (no Atlassian credentials or install required):

```bash
npm test
```

## Deploy to Atlassian Forge ($0 Hosting)
1. Install dependencies and Forge CLI:
   ```bash
   npm install
   npm install -g @forge/cli
   ```
2. Log in with your Atlassian developer account and API token:
   ```bash
   forge login
   ```
3. Register the app (this replaces `app.id` in `manifest.yml` with your real ARI):
   ```bash
   forge register
   ```
4. Validate, deploy, and install on your free Jira Cloud developer site:
   ```bash
   forge lint
   forge deploy
   forge install --product jira
   ```
5. Open **Jira Settings → Apps → Permission & Workflow Drift Auditor**, click **Run Audit Scan**, and approve your first baseline.

## Production & Paid via Atlassian
- Hosting runs entirely on Atlassian Forge (free tier, zero server bills).
- Zero `external.fetch` permissions in `manifest.yml` ensures customer data never leaves Atlassian Cloud.
- Switch to `production` environment (`forge deploy -e production`) when ready to list on the Atlassian Marketplace (see `MARKETPLACE-LISTING.md`).
