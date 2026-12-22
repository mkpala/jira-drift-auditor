import test from 'node:test';
import assert from 'node:assert/strict';

import { evaluateRisks, calculateGrade } from '../src/core/riskRules.js';
import { normalizeSnapshot, diffSnapshots } from '../src/core/driftEngine.js';
import {
  computeReportFingerprint,
  formatEvidenceMarkdown,
  sanitizeCsvCell,
  formatFindingsCsv,
} from '../src/core/evidenceExport.js';
import { evaluateLicense } from '../src/utils/license.js';

function makeCleanSnapshot() {
  return {
    capturedAt: '2026-12-22T08:00:00.000Z',
    permissionSchemes: [
      {
        id: 10000,
        name: 'Standard RBAC Scheme',
        permissions: [
          {
            permission: 'ADMINISTER_PROJECTS',
            holder: { type: 'projectRole', parameter: '10002' },
          },
          {
            permission: 'BROWSE_PROJECTS',
            holder: { type: 'group', parameter: 'engineering-team' },
          },
        ],
      },
    ],
    workflowSchemes: [
      {
        id: 20000,
        name: 'Release Approval Scheme',
        defaultWorkflow: 'approval-wf',
        draft: false,
        issueTypeMappings: {
          Story: 'feature-wf',
          Bug: 'bugfix-wf',
        },
      },
    ],
    projects: [
      {
        id: 30000,
        key: 'CORE',
        name: 'Core Platform',
        permissionSchemeId: '10000',
        workflowSchemeId: '20000',
      },
    ],
    auditRecords: [
      {
        category: 'issue',
        summary: 'Bulk issue export completed',
        created: '2026-12-22T07:55:00.000Z',
      },
    ],
  };
}

test('clean Jira snapshot scores 100 grade A with zero findings', () => {
  const result = evaluateRisks(makeCleanSnapshot());
  assert.equal(result.score, 100);
  assert.equal(result.grade, 'A');
  assert.equal(result.counts.total, 0);
  assert.deepEqual(result.findings, []);
});

test('calculateGrade respects all threshold boundaries', () => {
  assert.equal(calculateGrade(100), 'A');
  assert.equal(calculateGrade(90), 'A');
  assert.equal(calculateGrade(89), 'B');
  assert.equal(calculateGrade(80), 'B');
  assert.equal(calculateGrade(79), 'C');
  assert.equal(calculateGrade(70), 'C');
  assert.equal(calculateGrade(69), 'D');
  assert.equal(calculateGrade(55), 'D');
  assert.equal(calculateGrade(54), 'F');
  assert.equal(calculateGrade(0), 'F');
});

test('all 7 ISO 27001 / SOC 2 risk rules trigger accurately and clamp score to 0', () => {
  const riskySnapshot = {
    permissionSchemes: [
      {
        id: 1,
        name: 'Risky Scheme',
        permissions: [
          // 1. PERM_PUBLIC_ANONYMOUS (CRITICAL -25)
          { permission: 'BROWSE_PROJECTS', holder: { type: 'anyone' } },
          // 2. PERM_ANY_LOGGED_IN_SENSITIVE (HIGH -15)
          { permission: 'DELETE_ISSUES', holder: { type: 'applicationRole', parameter: '' } },
          // 3. PERM_BROAD_GROUP_ADMIN (HIGH -15)
          { permission: 'ADMINISTER_PROJECTS', holder: { type: 'group', parameter: 'jira-software-users' } },
          // 4. PERM_SINGLE_USER_DIRECT_GRANT (MEDIUM -7)
          { permission: 'EDIT_ISSUES', holder: { type: 'user', parameter: 'acct-123' } },
        ],
      },
    ],
    workflowSchemes: [
      // 5. WORKFLOW_DRAFT_UNPUBLISHED (MEDIUM -7)
      {
        id: 2,
        name: 'Draft Scheme',
        defaultWorkflow: 'custom-wf',
        draft: true,
        issueTypeMappings: { Task: 'task-wf' },
      },
      // 6. WORKFLOW_DEFAULT_UNMAPPED (LOW -3)
      {
        id: 3,
        name: 'Legacy Default Scheme',
        defaultWorkflow: 'jira',
        draft: false,
        issueTypeMappings: {},
      },
    ],
    auditRecords: [
      // 7a. AUDIT_PRIVILEGE_MUTATION_RECENT (HIGH -15: summary includes "permission")
      {
        category: 'permissions',
        summary: 'Global permission scheme updated',
        objectItem: { name: 'Risky Scheme' },
        created: '2026-12-22T07:00:00Z',
      },
      // 7b. AUDIT_PRIVILEGE_MUTATION_RECENT (MEDIUM -7: workflow mutation)
      {
        category: 'workflows',
        summary: 'Transition validator removed',
        objectItem: { name: 'Draft Scheme' },
        created: '2026-12-22T07:10:00Z',
      },
    ],
  };

  const result = evaluateRisks(riskySnapshot);
  const ruleIds = new Set(result.findings.map((f) => f.ruleId));

  assert.ok(ruleIds.has('PERM_PUBLIC_ANONYMOUS'));
  assert.ok(ruleIds.has('PERM_ANY_LOGGED_IN_SENSITIVE'));
  assert.ok(ruleIds.has('PERM_BROAD_GROUP_ADMIN'));
  assert.ok(ruleIds.has('PERM_SINGLE_USER_DIRECT_GRANT'));
  assert.ok(ruleIds.has('WORKFLOW_DRAFT_UNPUBLISHED'));
  assert.ok(ruleIds.has('WORKFLOW_DEFAULT_UNMAPPED'));
  assert.ok(ruleIds.has('AUDIT_PRIVILEGE_MUTATION_RECENT'));

  assert.equal(result.counts.critical, 1);
  assert.equal(result.counts.high, 3);
  assert.equal(result.counts.medium, 3);
  assert.equal(result.counts.low, 1);
  assert.equal(result.counts.total, 8);
  // Raw penalty: 25 + 45 + 21 + 3 = 94 => score 6, grade F
  assert.equal(result.score, 6);
  assert.equal(result.grade, 'F');
  assert.equal(result.findings[0].severity, 'CRITICAL');
  assert.equal(result.findings[result.findings.length - 1].severity, 'LOW');

  // Verify clamping at 0 when penalties exceed 100
  const extreme = {
    permissionSchemes: [
      {
        id: 9,
        name: 'Wide Open',
        permissions: [
          { permission: 'BROWSE_PROJECTS', holder: { type: 'anyone' } },
          { permission: 'CREATE_ISSUES', holder: { type: 'anyone' } },
          { permission: 'EDIT_ISSUES', holder: { type: 'anyone' } },
          { permission: 'DELETE_ISSUES', holder: { type: 'anyone' } },
          { permission: 'ADMINISTER_PROJECTS', holder: { type: 'anyone' } },
        ],
      },
    ],
  };
  const extremeResult = evaluateRisks(extreme);
  assert.equal(extremeResult.score, 0);
  assert.equal(extremeResult.grade, 'F');
});

test('normalizeSnapshot produces deterministic canonical output regardless of input order', () => {
  const snapA = normalizeSnapshot({
    capturedAt: '2026-12-22T08:00:00Z',
    permissionSchemes: [
      {
        id: 2,
        name: 'B',
        permissions: [
          { permission: 'EDIT_ISSUES', holder: { type: 'group', parameter: 'devs' } },
          { permission: 'BROWSE_PROJECTS', holder: { type: 'group', parameter: 'qa' } },
          { permission: 'BROWSE_PROJECTS', holder: { type: 'group', parameter: 'qa' } },
        ],
      },
      { id: 1, name: 'A', permissions: [] },
    ],
    workflowSchemes: [
      {
        id: 10,
        name: 'WF',
        defaultWorkflow: 'wf',
        draft: false,
        issueTypeMappings: { Story: 's-wf', Bug: 'b-wf' },
      },
    ],
    projects: [
      { id: 2, key: 'ZETA', name: 'Zeta' },
      { id: 1, key: 'ALPHA', name: 'Alpha' },
    ],
  });

  const snapB = normalizeSnapshot({
    capturedAt: '2026-12-22T08:00:00Z',
    permissionSchemes: [
      { id: 1, name: 'A', permissions: [] },
      {
        id: 2,
        name: 'B',
        permissions: [
          { permission: 'BROWSE_PROJECTS', holder: { type: 'group', parameter: 'qa' } },
          { permission: 'EDIT_ISSUES', holder: { type: 'group', parameter: 'devs' } },
        ],
      },
    ],
    workflowSchemes: [
      {
        id: 10,
        name: 'WF',
        defaultWorkflow: 'wf',
        draft: false,
        issueTypeMappings: { Bug: 'b-wf', Story: 's-wf' },
      },
    ],
    projects: [
      { id: 1, key: 'ALPHA', name: 'Alpha' },
      { id: 2, key: 'ZETA', name: 'Zeta' },
    ],
  });

  assert.deepEqual(snapA, snapB);
  assert.equal(JSON.stringify(snapA), JSON.stringify(snapB));
});

test('diffSnapshots handles missing baseline, zero drift, and multi-entity drift', () => {
  const base = normalizeSnapshot(makeCleanSnapshot());

  const noBaseline = diffSnapshots(null, base);
  assert.equal(noBaseline.hasBaseline, false);
  assert.equal(noBaseline.hasDrift, false);
  assert.equal(noBaseline.totalChanges, 0);

  const zeroDrift = diffSnapshots(base, base);
  assert.equal(zeroDrift.hasBaseline, true);
  assert.equal(zeroDrift.hasDrift, false);
  assert.equal(zeroDrift.totalChanges, 0);

  const mutatedRaw = makeCleanSnapshot();
  // Add anonymous grant (CRITICAL), remove existing BROWSE_PROJECTS grant (LOW)
  mutatedRaw.permissionSchemes[0].permissions = [
    { permission: 'ADMINISTER_PROJECTS', holder: { type: 'projectRole', parameter: '10002' } },
    { permission: 'BROWSE_PROJECTS', holder: { type: 'anyone' } },
  ];
  // Change workflow default, toggle draft, and alter issueTypeMapping
  mutatedRaw.workflowSchemes[0].defaultWorkflow = 'jira';
  mutatedRaw.workflowSchemes[0].draft = true;
  mutatedRaw.workflowSchemes[0].issueTypeMappings.Bug = 'hotfix-wf';
  // Reassign project permission scheme
  mutatedRaw.projects[0].permissionSchemeId = '99999';

  const current = normalizeSnapshot(mutatedRaw);
  const diff = diffSnapshots(base, current);

  assert.equal(diff.hasBaseline, true);
  assert.equal(diff.hasDrift, true);
  assert.equal(diff.criticalChanges, 1);
  assert.equal(diff.highChanges, 3);
  assert.equal(diff.totalChanges, 6);

  const categories = new Set(diff.changes.map((c) => c.category));
  assert.ok(categories.has('PERMISSION_GRANT_ADDED'));
  assert.ok(categories.has('PERMISSION_GRANT_REMOVED'));
  assert.ok(categories.has('WORKFLOW_DEFAULT_CHANGED'));
  assert.ok(categories.has('WORKFLOW_DRAFT_TOGGLED'));
  assert.ok(categories.has('WORKFLOW_MAPPING_CHANGED'));
  assert.ok(categories.has('PROJECT_PERMISSION_SCHEME_CHANGED'));
});

test('evidenceExport computes deterministic SHA-256 fingerprint, Markdown packet, and formula-safe CSV', () => {
  const report = {
    generatedAt: '2026-12-22T08:00:00.000Z',
    triggeredBy: 'manual',
    risks: {
      score: 75,
      grade: 'C',
      counts: { critical: 1, high: 0, medium: 0, low: 0, total: 1 },
      findings: [
        {
          ruleId: 'PERM_PUBLIC_ANONYMOUS',
          severity: 'CRITICAL',
          control: 'ISO 27001 A.5.15 / SOC 2 CC6.1',
          target: 'Scheme "A", B',
          summary: '=HYPERLINK("http://evil.example","Click")',
          remediation: 'Remove anyone holder',
        },
      ],
    },
    drift: {
      hasBaseline: true,
      hasDrift: true,
      totalChanges: 1,
      changes: [
        {
          category: 'PERMISSION_GRANT_ADDED',
          severity: 'CRITICAL',
          target: 'Scheme A :: BROWSE_PROJECTS',
          detail: 'Added grant for anyone.',
        },
      ],
    },
    warnings: ['Audit records: HTTP 403 (Jira Free plan)'],
  };

  const hash1 = computeReportFingerprint(report);
  const hash2 = computeReportFingerprint({ ...report, generatedAt: '2099-01-01T00:00:00.000Z' });
  assert.match(hash1, /^[a-f0-9]{64}$/);
  assert.equal(hash1, hash2);

  const md = formatEvidenceMarkdown(report);
  assert.ok(md.includes('# Jira Permission & Workflow Drift — Compliance Evidence Packet'));
  assert.ok(md.includes(`\`${hash1}\``));
  assert.ok(md.includes('| Severity | Rule | Control | Target | Summary | Remediation |'));
  assert.ok(md.includes('## 2. Configuration Drift Delta'));
  assert.ok(md.includes('## 3. Collection Warnings'));

  assert.equal(sanitizeCsvCell('=SUM(A1:A2)'), "'=SUM(A1:A2)");
  assert.equal(sanitizeCsvCell('+cmd'), "'+cmd");
  assert.equal(sanitizeCsvCell('-1+2'), "'-1+2");
  assert.equal(sanitizeCsvCell('@risk'), "'@risk");
  assert.equal(sanitizeCsvCell('Hello, "World"'), '"Hello, ""World"""');

  const csv = formatFindingsCsv(report.risks.findings, report.drift.changes);
  assert.ok(csv.includes('record_type,severity,id_or_category,control,target,summary,remediation'));
  assert.ok(csv.includes('"\'=HYPERLINK(""http://evil.example"",""Click"")"'));
  assert.ok(csv.includes('"Scheme ""A"", B"'));
  assert.ok(csv.includes('DRIFT,CRITICAL,PERMISSION_GRANT_ADDED'));
});

test('evaluateLicense handles dev, active prod, inactive prod, and missing prod license', () => {
  const dev = evaluateLicense(undefined, 'DEVELOPMENT');
  assert.equal(dev.allowed, true);
  assert.equal(dev.mode, 'development');

  const staging = evaluateLicense(null, 'STAGING');
  assert.equal(staging.allowed, true);

  const active = evaluateLicense({ isActive: true, billingPeriod: 'ANNUAL' }, 'PRODUCTION');
  assert.equal(active.allowed, true);
  assert.equal(active.mode, 'ANNUAL');

  const inactive = evaluateLicense({ isActive: false }, 'PRODUCTION');
  assert.equal(inactive.allowed, false);
  assert.equal(inactive.mode, 'inactive');

  const missingProd = evaluateLicense(undefined, 'PRODUCTION');
  assert.equal(missingProd.allowed, false);
  assert.equal(missingProd.mode, 'unlicensed');
});
