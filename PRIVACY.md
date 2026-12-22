# Privacy & Security Policy — Jira Permission & Workflow Drift Auditor

**Last Updated:** December 22, 2026  
**Publisher:** Mehmet Kerem Pala  
**Support Contact:** [mehmetkerempala@gmail.com](mailto:mehmetkerempala@gmail.com)  
**Issue Tracker:** [https://github.com/mkpala/jira-drift-auditor/issues](https://github.com/mkpala/jira-drift-auditor/issues)

## 1. Runs on Atlassian (Zero External Egress)
**Permission & Workflow Drift Auditor** runs exclusively on **Atlassian Forge** infrastructure. The application manifest declares **zero** external network permissions (`external.fetch` is not requested). Your Jira configuration data, permission schemes, workflow schemes, project metadata, and audit records **never leave Atlassian Cloud**.

## 2. Data Accessed (Read-Only Scopes)
The app requests only the minimum scopes required to audit configuration posture and detect drift:
- `storage:app` — Stores your approved baseline snapshot, latest audit report, and last 30 scan summaries inside tenant-isolated Forge Key-Value Store (`@forge/kvs`).
- `read:jira-work`, `read:project:jira`, `read:project-role:jira`, `read:permission-scheme:jira`, `read:workflow:jira`, `read:workflow-scheme:jira`, `read:audit-log:jira` — Read-only access to configuration metadata. The app never modifies Jira issues, permissions, or workflows.

## 3. Data Retention & Deletion
- Only the approved baseline, the latest scan report, and the most recent 30 summary entries are retained in Forge KVS storage for your site.
- No personal data is collected outside Atlassian's tenant-scoped configuration objects.
- Uninstalling the app from Jira Cloud permanently removes access and triggers Atlassian's standard Forge storage cleanup lifecycle.

## 4. Security & Support
If you discover a security concern or need assistance configuring ISO 27001 / SOC 2 evidence exports, email [mehmetkerempala@gmail.com](mailto:mehmetkerempala@gmail.com) or open an issue at [https://github.com/mkpala/jira-drift-auditor/issues](https://github.com/mkpala/jira-drift-auditor/issues).
