export const SEVERITY_PENALTIES = Object.freeze({
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 7,
  LOW: 3,
});

export const SEVERITY_RANK = Object.freeze({
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
});

export const SENSITIVE_PERMISSIONS = Object.freeze(
  new Set([
    'ADMINISTER_PROJECTS',
    'DELETE_ISSUES',
    'DELETE_ALL_COMMENTS',
    'DELETE_ALL_ATTACHMENTS',
    'EDIT_ALL_COMMENTS',
    'MANAGE_SPRINTS_PERMISSION',
  ]),
);

export const BROAD_GROUPS = Object.freeze(
  new Set([
    'jira-software-users',
    'jira-servicemanagement-users',
    'jira-core-users',
    'site-users',
    'users',
    'everyone',
  ]),
);

const BROAD_GROUP_ADMIN_PERMS = new Set(['ADMINISTER_PROJECTS', 'DELETE_ISSUES']);
const AUDIT_KEYWORDS = ['permission', 'role', 'workflow', 'group', 'scheme', 'security'];
const AUDIT_HIGH_KEYWORDS = ['permission', 'global', 'admin'];

/**
 * Extracts a string parameter from Jira permission grant holder objects.
 *
 * @param {object} holder
 * @returns {string}
 */
export function extractHolderParameter(holder) {
  if (!holder) return '';
  if (typeof holder.parameter === 'string') return holder.parameter.trim();
  if (typeof holder.value === 'string') return holder.value.trim();
  if (holder.group && typeof holder.group.name === 'string') return holder.group.name.trim();
  if (holder.projectRole && typeof holder.projectRole.name === 'string') {
    return holder.projectRole.name.trim();
  }
  if (holder.user && typeof holder.user.accountId === 'string') return holder.user.accountId.trim();
  return '';
}

/**
 * Maps a 0-100 posture score to a letter grade.
 *
 * @param {number} score
 * @returns {'A' | 'B' | 'C' | 'D' | 'F'}
 */
export function calculateGrade(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

/**
 * Evaluates ISO 27001 / SOC 2 security and governance risks for a Jira snapshot.
 *
 * @param {{
 *   permissionSchemes?: Array<object>,
 *   workflowSchemes?: Array<object>,
 *   projects?: Array<object>,
 *   auditRecords?: Array<object>
 * }} snapshot
 */
export function evaluateRisks(snapshot = {}) {
  const permissionSchemes = Array.isArray(snapshot.permissionSchemes)
    ? snapshot.permissionSchemes
    : [];
  const workflowSchemes = Array.isArray(snapshot.workflowSchemes)
    ? snapshot.workflowSchemes
    : [];
  const auditRecords = Array.isArray(snapshot.auditRecords) ? snapshot.auditRecords : [];

  const findings = [];

  for (const scheme of permissionSchemes) {
    const schemeLabel = scheme.name || `Scheme ${scheme.id ?? 'unknown'}`;
    const permissions = Array.isArray(scheme.permissions) ? scheme.permissions : [];

    for (const grant of permissions) {
      const perm = String(grant.permission || '').toUpperCase();
      const holder = grant.holder || {};
      const holderType = String(holder.type || '').trim();
      const holderParam = extractHolderParameter(holder);
      const target = `${schemeLabel} :: ${perm || 'UNKNOWN_PERMISSION'}`;

      if (holderType === 'anyone') {
        findings.push({
          ruleId: 'PERM_PUBLIC_ANONYMOUS',
          severity: 'CRITICAL',
          control: 'ISO 27001 A.5.15 / SOC 2 CC6.1',
          target,
          summary: `Anonymous public access ("anyone") is granted ${perm} in "${schemeLabel}".`,
          remediation: 'Remove the "anyone" holder and restrict access to explicit project roles or SSO groups.',
        });
      }

      if (holderType === 'applicationRole' && !holderParam && SENSITIVE_PERMISSIONS.has(perm)) {
        findings.push({
          ruleId: 'PERM_ANY_LOGGED_IN_SENSITIVE',
          severity: 'HIGH',
          control: 'ISO 27001 A.8.2 / SOC 2 CC6.3',
          target,
          summary: `Any logged-in user (wildcard applicationRole) has sensitive permission ${perm}.`,
          remediation: 'Replace wildcard applicationRole grants with least-privilege project roles.',
        });
      }

      if (
        holderType === 'group' &&
        BROAD_GROUPS.has(holderParam.toLowerCase()) &&
        BROAD_GROUP_ADMIN_PERMS.has(perm)
      ) {
        findings.push({
          ruleId: 'PERM_BROAD_GROUP_ADMIN',
          severity: 'HIGH',
          control: 'ISO 27001 A.8.2 / SOC 2 CC6.2',
          target,
          summary: `Broad default group "${holderParam}" is granted ${perm}.`,
          remediation: `Remove "${holderParam}" from ${perm} and assign a dedicated, reviewed admin/lead group.`,
        });
      }

      if (holderType === 'user') {
        findings.push({
          ruleId: 'PERM_SINGLE_USER_DIRECT_GRANT',
          severity: 'MEDIUM',
          control: 'ISO 27001 A.5.18 / SOC 2 CC6.2',
          target,
          summary: `Direct user grant (${holderParam || 'unknown user'}) bypasses RBAC groups/roles.`,
          remediation: 'Assign permissions through groups or project roles to simplify offboarding and access reviews.',
        });
      }
    }
  }

  for (const ws of workflowSchemes) {
    const wsLabel = ws.name || `Workflow Scheme ${ws.id ?? 'unknown'}`;
    const mappings = ws.issueTypeMappings && typeof ws.issueTypeMappings === 'object'
      ? ws.issueTypeMappings
      : {};

    if (ws.draft === true) {
      findings.push({
        ruleId: 'WORKFLOW_DRAFT_UNPUBLISHED',
        severity: 'MEDIUM',
        control: 'SOC 2 CC8.1',
        target: wsLabel,
        summary: `Workflow scheme "${wsLabel}" has an unpublished draft awaiting release or cleanup.`,
        remediation: 'Review pending workflow draft changes against change-management approval, then publish or discard.',
      });
    }

    if (ws.defaultWorkflow === 'jira' && Object.keys(mappings).length === 0) {
      findings.push({
        ruleId: 'WORKFLOW_DEFAULT_UNMAPPED',
        severity: 'LOW',
        control: 'ISO 27001 A.8.32',
        target: wsLabel,
        summary: `Workflow scheme "${wsLabel}" relies solely on the default "jira" workflow with no issue-type mappings.`,
        remediation: 'Document explicit workflow mappings for regulated issue types requiring approvals or segregation of duties.',
      });
    }
  }

  for (const record of auditRecords) {
    const category = String(record.category || '');
    const summary = String(record.summary || '');
    const haystack = `${category} ${summary}`.toLowerCase();

    if (AUDIT_KEYWORDS.some((kw) => haystack.includes(kw))) {
      const summaryLower = summary.toLowerCase();
      const severity = AUDIT_HIGH_KEYWORDS.some((kw) => summaryLower.includes(kw))
        ? 'HIGH'
        : 'MEDIUM';
      const target = record.objectItem?.name || category || 'Jira Audit Log';
      const when = record.created ? ` (${record.created})` : '';

      findings.push({
        ruleId: 'AUDIT_PRIVILEGE_MUTATION_RECENT',
        severity,
        control: 'SOC 2 CC7.2 / ISO 27001 A.8.15',
        target,
        summary: `Security-relevant configuration change logged${when}: ${summary || category}.`,
        remediation: 'Confirm this change matches an approved ticket and accept the new baseline only after verification.',
      });
    }
  }

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const ruleDiff = a.ruleId.localeCompare(b.ruleId);
    if (ruleDiff !== 0) return ruleDiff;
    return a.target.localeCompare(b.target);
  });

  const counts = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  let penalty = 0;

  for (const finding of findings) {
    if (finding.severity === 'CRITICAL') counts.critical += 1;
    else if (finding.severity === 'HIGH') counts.high += 1;
    else if (finding.severity === 'MEDIUM') counts.medium += 1;
    else counts.low += 1;
    penalty += SEVERITY_PENALTIES[finding.severity] || 0;
  }

  const score = Math.max(0, 100 - penalty);
  return {
    score,
    grade: calculateGrade(score),
    counts,
    findings,
  };
}
