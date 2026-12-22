import { createHash } from 'node:crypto';

const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

/**
 * Computes a deterministic SHA-256 fingerprint over the canonicalized report contents.
 *
 * @param {object} report
 * @returns {string} 64-character lowercase hex digest
 */
export function computeReportFingerprint(report = {}) {
  const canonicalPayload = {
    score: report.risks?.score ?? 0,
    grade: report.risks?.grade ?? 'F',
    counts: report.risks?.counts ?? {},
    findings: (report.risks?.findings || []).map((f) => ({
      ruleId: f.ruleId,
      severity: f.severity,
      control: f.control,
      target: f.target,
      summary: f.summary,
    })),
    drift: {
      hasBaseline: Boolean(report.drift?.hasBaseline),
      hasDrift: Boolean(report.drift?.hasDrift),
      totalChanges: report.drift?.totalChanges ?? 0,
      changes: (report.drift?.changes || []).map((c) => ({
        category: c.category,
        severity: c.severity,
        target: c.target,
        detail: c.detail,
      })),
    },
  };

  return createHash('sha256')
    .update(JSON.stringify(canonicalPayload))
    .digest('hex');
}

function escapeMd(value) {
  return String(value ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

/**
 * Formats an ISO 27001 / SOC 2 ready Markdown compliance evidence packet.
 *
 * @param {object} report
 * @returns {string}
 */
export function formatEvidenceMarkdown(report = {}) {
  const fingerprint = report.fingerprint || computeReportFingerprint(report);
  const findings = report.risks?.findings || [];
  const driftChanges = report.drift?.changes || [];
  const warnings = report.warnings || [];
  const counts = report.risks?.counts || { critical: 0, high: 0, medium: 0, low: 0, total: 0 };

  const lines = [
    '# Jira Permission & Workflow Drift — Compliance Evidence Packet',
    '',
    `- **Generated At:** ${report.generatedAt || new Date().toISOString()}`,
    `- **Triggered By:** ${report.triggeredBy || 'manual'}`,
    `- **Posture Score:** ${report.risks?.score ?? 0} / 100 (Grade **${report.risks?.grade ?? 'F'}**)`,
    `- **Findings:** ${counts.total ?? 0} total (${counts.critical ?? 0} Critical, ${counts.high ?? 0} High, ${counts.medium ?? 0} Medium, ${counts.low ?? 0} Low)`,
    `- **Drift Status:** ${report.drift?.hasBaseline ? (report.drift.hasDrift ? `${report.drift.totalChanges} change(s) detected` : 'No drift from approved baseline') : 'No baseline established'}`,
    `- **SHA-256 Integrity Hash:** \`${fingerprint}\``,
    '',
    '## 1. Risk Findings (ISO 27001 / SOC 2)',
    '',
  ];

  if (findings.length === 0) {
    lines.push('_No security or governance risks detected._');
  } else {
    lines.push('| Severity | Rule | Control | Target | Summary | Remediation |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const f of findings) {
      lines.push(
        `| ${escapeMd(f.severity)} | \`${escapeMd(f.ruleId)}\` | ${escapeMd(f.control)} | ${escapeMd(f.target)} | ${escapeMd(f.summary)} | ${escapeMd(f.remediation)} |`,
      );
    }
  }

  lines.push('', '## 2. Configuration Drift Delta', '');

  if (!report.drift?.hasBaseline) {
    lines.push('_Baseline has not been approved yet. Approve the current snapshot to enable drift tracking._');
  } else if (driftChanges.length === 0) {
    lines.push('_Configuration matches the approved baseline with zero drift._');
  } else {
    lines.push('| Severity | Category | Target | Detail |');
    lines.push('| --- | --- | --- | --- |');
    for (const c of driftChanges) {
      lines.push(
        `| ${escapeMd(c.severity)} | \`${escapeMd(c.category)}\` | ${escapeMd(c.target)} | ${escapeMd(c.detail)} |`,
      );
    }
  }

  if (warnings.length > 0) {
    lines.push('', '## 3. Collection Warnings', '');
    for (const w of warnings) {
      lines.push(`- ${escapeMd(w)}`);
    }
  }

  return lines.join('\n');
}

/**
 * Neutralizes CSV formula injection and applies RFC 4180 quoting.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function sanitizeCsvCell(value) {
  let str = String(value ?? '');
  if (FORMULA_PREFIX_RE.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Exports findings and drift changes as a unified RFC 4180 CSV string.
 *
 * @param {Array<object>} findings
 * @param {Array<object>} driftChanges
 * @returns {string}
 */
export function formatFindingsCsv(findings = [], driftChanges = []) {
  const header = 'record_type,severity,id_or_category,control,target,summary,remediation';
  const rows = [header];

  for (const f of findings) {
    rows.push(
      [
        'FINDING',
        f.severity,
        f.ruleId,
        f.control,
        f.target,
        f.summary,
        f.remediation,
      ]
        .map(sanitizeCsvCell)
        .join(','),
    );
  }

  for (const c of driftChanges) {
    rows.push(
      [
        'DRIFT',
        c.severity,
        c.category,
        'SOC 2 CC8.1 / ISO 27001 A.8.32',
        c.target,
        c.detail,
        'Verify authorized change ticket before accepting updated baseline.',
      ]
        .map(sanitizeCsvCell)
        .join(','),
    );
  }

  return rows.join('\n');
}
