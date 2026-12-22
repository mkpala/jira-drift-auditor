import Resolver from '@forge/resolver';
import { getAppContext } from '@forge/api';
import { collectJiraSnapshot } from './services/jiraClient.js';
import {
  getBaseline,
  saveBaseline,
  getLatestReport,
  saveLatestReport,
  getHistory,
  appendHistory,
} from './services/storageService.js';
import { evaluateRisks } from './core/riskRules.js';
import { normalizeSnapshot, diffSnapshots } from './core/driftEngine.js';
import {
  computeReportFingerprint,
  formatEvidenceMarkdown,
  formatFindingsCsv,
} from './core/evidenceExport.js';
import { evaluateLicense } from './utils/license.js';

const resolver = new Resolver();

function checkAccess(contextLicense) {
  let environmentType = 'PRODUCTION';
  let appLicense = contextLicense;
  try {
    const appContext = getAppContext();
    environmentType = appContext?.environmentType || 'PRODUCTION';
    if (!appLicense && appContext?.license) {
      appLicense = appContext.license;
    }
  } catch {
    // Fallback to resolver context license only
  }
  return evaluateLicense(appLicense, environmentType);
}

async function executeFullScan(triggeredBy = 'manual') {
  const rawSnapshot = await collectJiraSnapshot();
  const normalizedSnapshot = normalizeSnapshot(rawSnapshot);
  const risks = evaluateRisks(rawSnapshot);
  const baseline = await getBaseline();
  const drift = diffSnapshots(baseline, normalizedSnapshot);

  const report = {
    generatedAt: rawSnapshot.capturedAt,
    triggeredBy,
    snapshot: normalizedSnapshot,
    risks,
    drift,
    warnings: rawSnapshot.warnings || [],
  };
  report.fingerprint = computeReportFingerprint(report);

  await saveLatestReport(report);
  await appendHistory({
    generatedAt: report.generatedAt,
    triggeredBy: report.triggeredBy,
    score: risks.score,
    grade: risks.grade,
    findingsTotal: risks.counts.total,
    driftTotal: drift.totalChanges,
    fingerprint: report.fingerprint,
  });

  return report;
}

resolver.define('getDashboardData', async ({ context }) => {
  const license = checkAccess(context?.license);
  const [latestReport, baseline, history] = await Promise.all([
    getLatestReport(),
    getBaseline(),
    getHistory(),
  ]);

  return {
    license,
    latestReport,
    baselineMeta: baseline
      ? {
          capturedAt: baseline.capturedAt,
          permissionSchemeCount: baseline.permissionSchemes?.length ?? 0,
          workflowSchemeCount: baseline.workflowSchemes?.length ?? 0,
          projectCount: baseline.projects?.length ?? 0,
        }
      : null,
    history,
  };
});

resolver.define('runScan', async ({ context }) => {
  const license = checkAccess(context?.license);
  if (!license.allowed) {
    return { license, error: license.reason, report: null };
  }

  const report = await executeFullScan('manual');
  const history = await getHistory();
  return { license, report, history };
});

resolver.define('acceptBaseline', async ({ context }) => {
  const license = checkAccess(context?.license);
  if (!license.allowed) {
    return { success: false, error: license.reason };
  }

  const latestReport = await getLatestReport();
  if (!latestReport?.snapshot) {
    return { success: false, error: 'Run an audit scan before approving a baseline.' };
  }

  await saveBaseline(latestReport.snapshot);
  const updatedDrift = diffSnapshots(latestReport.snapshot, latestReport.snapshot);
  const updatedReport = {
    ...latestReport,
    drift: updatedDrift,
  };
  updatedReport.fingerprint = computeReportFingerprint(updatedReport);
  await saveLatestReport(updatedReport);

  return {
    success: true,
    baselineCapturedAt: latestReport.snapshot.capturedAt,
    report: updatedReport,
  };
});

resolver.define('exportEvidence', async ({ context }) => {
  const license = checkAccess(context?.license);
  if (!license.allowed) {
    return { error: license.reason, markdown: '', csv: '', fingerprint: '' };
  }

  const latestReport = await getLatestReport();
  if (!latestReport) {
    return {
      error: 'No scan report found. Run an audit scan first.',
      markdown: '',
      csv: '',
      fingerprint: '',
    };
  }

  const fingerprint = latestReport.fingerprint || computeReportFingerprint(latestReport);
  const markdown = formatEvidenceMarkdown({ ...latestReport, fingerprint });
  const csv = formatFindingsCsv(
    latestReport.risks?.findings || [],
    latestReport.drift?.changes || [],
  );

  return { markdown, csv, fingerprint };
});

export const handler = resolver.getDefinitions();

export const scheduledScan = async () => {
  const appContext = getAppContext();
  const license = evaluateLicense(appContext?.license, appContext?.environmentType);
  if (!license.allowed) {
    console.log(`Scheduled drift scan skipped: ${license.reason}`);
    return;
  }

  const report = await executeFullScan('scheduled');
  console.log(
    `Scheduled drift scan completed: score=${report.risks.score}, drift=${report.drift.totalChanges}`,
  );
};
