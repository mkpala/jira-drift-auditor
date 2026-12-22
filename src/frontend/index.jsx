import React, { useEffect, useState, useCallback } from 'react';
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  ButtonGroup,
  CodeBlock,
  DynamicTable,
  Heading,
  Inline,
  Lozenge,
  SectionMessage,
  Spinner,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
} from '@forge/react';
import { invoke } from '@forge/bridge';

function severityAppearance(severity) {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'removed';
  if (severity === 'MEDIUM') return 'moved';
  return 'inprogress';
}

function gradeAppearance(grade) {
  if (grade === 'A' || grade === 'B') return 'success';
  if (grade === 'C') return 'moved';
  return 'removed';
}

const FINDINGS_HEAD = {
  cells: [
    { key: 'severity', content: 'Severity', isSortable: true },
    { key: 'rule', content: 'Rule', isSortable: true },
    { key: 'control', content: 'Control', isSortable: true },
    { key: 'target', content: 'Target' },
    { key: 'remediation', content: 'Remediation' },
  ],
};

const DRIFT_HEAD = {
  cells: [
    { key: 'severity', content: 'Severity', isSortable: true },
    { key: 'category', content: 'Drift Type', isSortable: true },
    { key: 'target', content: 'Target' },
    { key: 'detail', content: 'Detail' },
  ],
};

const HISTORY_HEAD = {
  cells: [
    { key: 'time', content: 'Timestamp' },
    { key: 'trigger', content: 'Trigger' },
    { key: 'score', content: 'Score' },
    { key: 'grade', content: 'Grade' },
    { key: 'risks', content: 'Findings' },
    { key: 'drift', content: 'Drift Changes' },
  ],
};

const App = () => {
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [license, setLicense] = useState({ allowed: true, mode: 'unknown', reason: '' });
  const [report, setReport] = useState(null);
  const [baselineMeta, setBaselineMeta] = useState(null);
  const [history, setHistory] = useState([]);
  const [statusMessage, setStatusMessage] = useState(null);
  const [exportData, setExportData] = useState(null);
  const [exportFormat, setExportFormat] = useState('markdown');

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    try {
      const data = await invoke('getDashboardData');
      if (data?.license) setLicense(data.license);
      setReport(data?.latestReport || null);
      setBaselineMeta(data?.baselineMeta || null);
      setHistory(Array.isArray(data?.history) ? data.history : []);
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        text: `Failed to load audit dashboard: ${err?.message || 'Unknown error'}`,
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  const handleRunScan = async () => {
    setBusy(true);
    setStatusMessage(null);
    setExportData(null);
    try {
      const result = await invoke('runScan');
      if (result?.license) setLicense(result.license);
      if (result?.error) {
        setStatusMessage({ appearance: 'warning', text: result.error });
        return;
      }
      setReport(result?.report || null);
      if (Array.isArray(result?.history)) setHistory(result.history);
      setStatusMessage({
        appearance: 'success',
        text: 'Audit scan completed and saved to Forge storage.',
      });
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        text: `Audit scan failed: ${err?.message || 'Unknown error'}`,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleAcceptBaseline = async () => {
    setBusy(true);
    setStatusMessage(null);
    try {
      const result = await invoke('acceptBaseline');
      if (!result?.success) {
        setStatusMessage({
          appearance: 'warning',
          text: result?.error || 'Could not approve baseline.',
        });
        return;
      }
      if (result?.report) setReport(result.report);
      setBaselineMeta({
        capturedAt: result.baselineCapturedAt,
        permissionSchemeCount: result.report?.snapshot?.permissionSchemes?.length ?? 0,
        workflowSchemeCount: result.report?.snapshot?.workflowSchemes?.length ?? 0,
        projectCount: result.report?.snapshot?.projects?.length ?? 0,
      });
      setExportData(null);
      setStatusMessage({
        appearance: 'success',
        text: `Baseline approved (${result.baselineCapturedAt}). Drift tracking is now active.`,
      });
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        text: `Baseline update failed: ${err?.message || 'Unknown error'}`,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleLoadExport = async (format) => {
    setExportFormat(format);
    if (exportData) return;
    setBusy(true);
    try {
      const data = await invoke('exportEvidence');
      if (data?.error) {
        setStatusMessage({ appearance: 'warning', text: data.error });
        return;
      }
      setExportData(data);
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        text: `Export generation failed: ${err?.message || 'Unknown error'}`,
      });
    } finally {
      setBusy(false);
    }
  };

  if (loading) {
    return (
      <Box padding="space.300">
        <Inline space="space.150" alignBlock="center">
          <Spinner size="medium" />
          <Text>Loading Jira Permission &amp; Workflow Drift Auditor...</Text>
        </Inline>
      </Box>
    );
  }

  const findings = report?.risks?.findings || [];
  const driftChanges = report?.drift?.changes || [];
  const warnings = report?.warnings || [];

  const findingRows = findings.map((f, idx) => ({
    key: `finding-${idx}`,
    cells: [
      {
        key: `sev-${idx}`,
        content: <Lozenge appearance={severityAppearance(f.severity)}>{f.severity}</Lozenge>,
      },
      { key: `rule-${idx}`, content: <Text>{f.ruleId}</Text> },
      { key: `ctrl-${idx}`, content: <Text>{f.control}</Text> },
      { key: `tgt-${idx}`, content: <Text>{f.target}</Text> },
      { key: `rem-${idx}`, content: <Text>{f.remediation}</Text> },
    ],
  }));

  const driftRows = driftChanges.map((c, idx) => ({
    key: `drift-${idx}`,
    cells: [
      {
        key: `dsev-${idx}`,
        content: <Lozenge appearance={severityAppearance(c.severity)}>{c.severity}</Lozenge>,
      },
      { key: `dcat-${idx}`, content: <Text>{c.category}</Text> },
      { key: `dtgt-${idx}`, content: <Text>{c.target}</Text> },
      { key: `ddet-${idx}`, content: <Text>{c.detail}</Text> },
    ],
  }));

  const historyRows = history.map((h, idx) => ({
    key: `hist-${idx}`,
    cells: [
      { key: `ht-${idx}`, content: <Text>{h.generatedAt}</Text> },
      { key: `htr-${idx}`, content: <Text>{h.triggeredBy}</Text> },
      { key: `hs-${idx}`, content: <Badge>{h.score}</Badge> },
      {
        key: `hg-${idx}`,
        content: <Lozenge appearance={gradeAppearance(h.grade)}>{h.grade}</Lozenge>,
      },
      { key: `hf-${idx}`, content: <Badge appearance="primary">{h.findingsTotal}</Badge> },
      {
        key: `hd-${idx}`,
        content: (
          <Badge appearance={h.driftTotal > 0 ? 'important' : 'default'}>{h.driftTotal}</Badge>
        ),
      },
    ],
  }));

  return (
    <Box padding="space.200">
      <Stack space="space.200">
        <Inline spread="space-between" alignBlock="center">
          <Stack space="space.050">
            <Heading as="h1" size="large">
              Jira Permission &amp; Workflow Drift Auditor
            </Heading>
            <Text>
              ISO 27001 / SOC 2 posture checks and baseline drift monitoring — Runs on Atlassian (zero external egress).
            </Text>
          </Stack>
          <ButtonGroup>
            <Button
              appearance="primary"
              isDisabled={!license.allowed || busy}
              onClick={handleRunScan}
            >
              {busy ? 'Working...' : 'Run Audit Scan'}
            </Button>
            <Button
              appearance="default"
              isDisabled={!license.allowed || busy || !report}
              onClick={handleAcceptBaseline}
            >
              Approve Current as Baseline
            </Button>
          </ButtonGroup>
        </Inline>

        {!license.allowed && (
          <SectionMessage title="License Required" appearance="warning">
            <Text>
              {license.reason || 'Activate your Atlassian Marketplace subscription to run scans and export evidence.'}
            </Text>
          </SectionMessage>
        )}

        {statusMessage && (
          <SectionMessage appearance={statusMessage.appearance}>
            <Text>{statusMessage.text}</Text>
          </SectionMessage>
        )}

        {warnings.length > 0 && (
          <SectionMessage title="Partial Data Warnings" appearance="warning">
            <Stack space="space.050">
              {warnings.map((w, idx) => (
                <Text key={`warn-${idx}`}>• {w}</Text>
              ))}
            </Stack>
          </SectionMessage>
        )}

        {report && (
          <Inline space="space.200" alignBlock="center">
            <Inline space="space.075" alignBlock="center">
              <Text>Score:</Text>
              <Badge appearance={report.risks.score >= 80 ? 'primary' : 'important'}>
                {report.risks.score}
              </Badge>
              <Lozenge appearance={gradeAppearance(report.risks.grade)}>
                Grade {report.risks.grade}
              </Lozenge>
            </Inline>
            <Inline space="space.075" alignBlock="center">
              <Text>Drift:</Text>
              <Lozenge
                appearance={
                  !report.drift.hasBaseline
                    ? 'default'
                    : report.drift.hasDrift
                      ? 'removed'
                      : 'success'
                }
              >
                {!report.drift.hasBaseline
                  ? 'No Baseline'
                  : report.drift.hasDrift
                    ? `${report.drift.totalChanges} Drift Change(s)`
                    : 'Zero Drift'}
              </Lozenge>
            </Inline>
            {baselineMeta && (
              <Text>Baseline: {baselineMeta.capturedAt}</Text>
            )}
          </Inline>
        )}

        <Tabs id="drift-auditor-tabs">
          <TabList>
            <Tab>Risk Findings ({findings.length})</Tab>
            <Tab>Configuration Drift ({driftChanges.length})</Tab>
            <Tab>Scan History ({history.length})</Tab>
            <Tab>Compliance Export</Tab>
          </TabList>

          <TabPanel>
            <Box paddingBlockStart="space.200">
              <DynamicTable
                head={FINDINGS_HEAD}
                rows={findingRows}
                rowsPerPage={10}
                emptyView="No risk findings recorded. Run an audit scan to inspect your Jira configuration."
              />
            </Box>
          </TabPanel>

          <TabPanel>
            <Box paddingBlockStart="space.200">
              <DynamicTable
                head={DRIFT_HEAD}
                rows={driftRows}
                rowsPerPage={10}
                emptyView={
                  report?.drift?.hasBaseline
                    ? 'Zero drift detected relative to the approved baseline.'
                    : 'No baseline approved yet. Run a scan and click "Approve Current as Baseline".'
                }
              />
            </Box>
          </TabPanel>

          <TabPanel>
            <Box paddingBlockStart="space.200">
              <DynamicTable
                head={HISTORY_HEAD}
                rows={historyRows}
                rowsPerPage={10}
                emptyView="No scan history recorded yet."
              />
            </Box>
          </TabPanel>

          <TabPanel>
            <Box paddingBlockStart="space.200">
              <Stack space="space.150">
                <ButtonGroup>
                  <Button
                    appearance={exportFormat === 'markdown' ? 'primary' : 'default'}
                    isDisabled={!license.allowed || !report || busy}
                    onClick={() => handleLoadExport('markdown')}
                  >
                    Generate Markdown Packet
                  </Button>
                  <Button
                    appearance={exportFormat === 'csv' ? 'primary' : 'default'}
                    isDisabled={!license.allowed || !report || busy}
                    onClick={() => handleLoadExport('csv')}
                  >
                    Generate CSV Export
                  </Button>
                </ButtonGroup>

                {exportData ? (
                  <Stack space="space.100">
                    <Text>SHA-256 Integrity Hash: {exportData.fingerprint}</Text>
                    <CodeBlock
                      language={exportFormat === 'markdown' ? 'markdown' : 'text'}
                      text={
                        exportFormat === 'markdown' ? exportData.markdown : exportData.csv
                      }
                      showLineNumbers={true}
                    />
                  </Stack>
                ) : (
                  <Text>
                    Select a format above to generate an ISO 27001 / SOC 2 evidence packet with a SHA-256 integrity hash.
                  </Text>
                )}
              </Stack>
            </Box>
          </TabPanel>
        </Tabs>
      </Stack>
    </Box>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
