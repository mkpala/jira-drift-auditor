import { kvs } from '@forge/kvs';

const BASELINE_KEY = 'drift_auditor:baseline';
const LATEST_REPORT_KEY = 'drift_auditor:latest_report';
const HISTORY_KEY = 'drift_auditor:history';
const MAX_HISTORY_ENTRIES = 30;

export async function getBaseline() {
  return (await kvs.get(BASELINE_KEY)) || null;
}

export async function saveBaseline(normalizedSnapshot) {
  await kvs.set(BASELINE_KEY, normalizedSnapshot);
  return normalizedSnapshot;
}

export async function getLatestReport() {
  return (await kvs.get(LATEST_REPORT_KEY)) || null;
}

export async function saveLatestReport(report) {
  await kvs.set(LATEST_REPORT_KEY, report);
  return report;
}

export async function getHistory() {
  const history = await kvs.get(HISTORY_KEY);
  return Array.isArray(history) ? history : [];
}

export async function appendHistory(entry) {
  const existing = await getHistory();
  const updated = [entry, ...existing].slice(0, MAX_HISTORY_ENTRIES);
  await kvs.set(HISTORY_KEY, updated);
  return updated;
}
