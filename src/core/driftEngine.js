import { SENSITIVE_PERMISSIONS, extractHolderParameter } from './riskRules.js';

function sortEntriesAsObject(obj) {
  const result = {};
  if (!obj || typeof obj !== 'object') return result;
  for (const key of Object.keys(obj).sort()) {
    result[key] = String(obj[key]);
  }
  return result;
}

function grantKey(grant) {
  return `${grant.permission}|${grant.holderType}|${grant.holderParameter}`;
}

/**
 * Normalizes raw Jira configuration data into a deterministic canonical snapshot.
 *
 * @param {object} rawSnapshot
 * @returns {{
 *   capturedAt: string,
 *   permissionSchemes: Array<object>,
 *   workflowSchemes: Array<object>,
 *   projects: Array<object>
 * }}
 */
export function normalizeSnapshot(rawSnapshot = {}) {
  const capturedAt = rawSnapshot.capturedAt
    ? new Date(rawSnapshot.capturedAt).toISOString()
    : new Date().toISOString();

  const rawPermSchemes = Array.isArray(rawSnapshot.permissionSchemes)
    ? rawSnapshot.permissionSchemes
    : [];
  const permissionSchemes = rawPermSchemes
    .map((scheme) => {
      const seen = new Set();
      const grants = [];
      for (const item of Array.isArray(scheme.permissions) ? scheme.permissions : []) {
        const grant = {
          permission: String(item.permission || '').toUpperCase(),
          holderType: String(item.holder?.type || '').trim(),
          holderParameter: extractHolderParameter(item.holder),
        };
        const key = grantKey(grant);
        if (!seen.has(key)) {
          seen.add(key);
          grants.push(grant);
        }
      }
      grants.sort((a, b) => grantKey(a).localeCompare(grantKey(b)));

      return {
        id: String(scheme.id ?? ''),
        name: String(scheme.name || ''),
        grants,
      };
    })
    .sort((a, b) => a.id.localeCompare(b.id));

  const rawWorkflowSchemes = Array.isArray(rawSnapshot.workflowSchemes)
    ? rawSnapshot.workflowSchemes
    : [];
  const workflowSchemes = rawWorkflowSchemes
    .map((ws) => ({
      id: String(ws.id ?? ''),
      name: String(ws.name || ''),
      defaultWorkflow: String(ws.defaultWorkflow || ''),
      draft: Boolean(ws.draft),
      issueTypeMappings: sortEntriesAsObject(ws.issueTypeMappings),
    }))
    .sort((a, b) => a.id.localeCompare(b.id));

  const rawProjects = Array.isArray(rawSnapshot.projects) ? rawSnapshot.projects : [];
  const projects = rawProjects
    .map((proj) => ({
      id: String(proj.id ?? ''),
      key: String(proj.key || ''),
      name: String(proj.name || ''),
      permissionSchemeId:
        proj.permissionSchemeId != null ? String(proj.permissionSchemeId) : null,
      workflowSchemeId:
        proj.workflowSchemeId != null ? String(proj.workflowSchemeId) : null,
    }))
    .sort((a, b) => a.key.localeCompare(b.key));

  return {
    capturedAt,
    permissionSchemes,
    workflowSchemes,
    projects,
  };
}

/**
 * Compares a baseline normalized snapshot against a current normalized snapshot.
 *
 * @param {object | null | undefined} baseline
 * @param {object} current
 */
export function diffSnapshots(baseline, current) {
  if (!baseline) {
    return {
      hasBaseline: false,
      hasDrift: false,
      totalChanges: 0,
      criticalChanges: 0,
      highChanges: 0,
      changes: [],
    };
  }

  const changes = [];

  // 1. Permission schemes & grants
  const basePermMap = new Map((baseline.permissionSchemes || []).map((s) => [s.id, s]));
  const currPermMap = new Map((current.permissionSchemes || []).map((s) => [s.id, s]));

  for (const [id, scheme] of currPermMap.entries()) {
    if (!basePermMap.has(id)) {
      changes.push({
        category: 'PERMISSION_SCHEME_ADDED',
        severity: 'MEDIUM',
        target: scheme.name || id,
        detail: `Permission scheme "${scheme.name || id}" was added with ${scheme.grants.length} grant(s).`,
      });
      continue;
    }

    const baseScheme = basePermMap.get(id);
    const baseGrants = new Map((baseScheme.grants || []).map((g) => [grantKey(g), g]));
    const currGrants = new Map((scheme.grants || []).map((g) => [grantKey(g), g]));

    for (const [gk, grant] of currGrants.entries()) {
      if (!baseGrants.has(gk)) {
        let severity = 'MEDIUM';
        if (grant.holderType === 'anyone') severity = 'CRITICAL';
        else if (SENSITIVE_PERMISSIONS.has(grant.permission)) severity = 'HIGH';

        changes.push({
          category: 'PERMISSION_GRANT_ADDED',
          severity,
          target: `${scheme.name || id} :: ${grant.permission}`,
          detail: `Added grant for ${grant.holderType}${grant.holderParameter ? `(${grant.holderParameter})` : ''}.`,
        });
      }
    }

    for (const [gk, grant] of baseGrants.entries()) {
      if (!currGrants.has(gk)) {
        changes.push({
          category: 'PERMISSION_GRANT_REMOVED',
          severity: 'LOW',
          target: `${scheme.name || id} :: ${grant.permission}`,
          detail: `Removed grant for ${grant.holderType}${grant.holderParameter ? `(${grant.holderParameter})` : ''}.`,
        });
      }
    }
  }

  for (const [id, scheme] of basePermMap.entries()) {
    if (!currPermMap.has(id)) {
      changes.push({
        category: 'PERMISSION_SCHEME_REMOVED',
        severity: 'MEDIUM',
        target: scheme.name || id,
        detail: `Permission scheme "${scheme.name || id}" was removed.`,
      });
    }
  }

  // 2. Workflow schemes
  const baseWfMap = new Map((baseline.workflowSchemes || []).map((w) => [w.id, w]));
  const currWfMap = new Map((current.workflowSchemes || []).map((w) => [w.id, w]));

  for (const [id, ws] of currWfMap.entries()) {
    if (!baseWfMap.has(id)) {
      changes.push({
        category: 'WORKFLOW_SCHEME_ADDED',
        severity: 'MEDIUM',
        target: ws.name || id,
        detail: `Workflow scheme "${ws.name || id}" was added.`,
      });
      continue;
    }

    const baseWs = baseWfMap.get(id);
    if (baseWs.defaultWorkflow !== ws.defaultWorkflow) {
      changes.push({
        category: 'WORKFLOW_DEFAULT_CHANGED',
        severity: 'HIGH',
        target: ws.name || id,
        detail: `Default workflow changed from "${baseWs.defaultWorkflow}" to "${ws.defaultWorkflow}".`,
      });
    }

    if (Boolean(baseWs.draft) !== Boolean(ws.draft)) {
      changes.push({
        category: 'WORKFLOW_DRAFT_TOGGLED',
        severity: 'MEDIUM',
        target: ws.name || id,
        detail: `Workflow scheme draft flag changed from ${Boolean(baseWs.draft)} to ${Boolean(ws.draft)}.`,
      });
    }

    const baseMappings = baseWs.issueTypeMappings || {};
    const currMappings = ws.issueTypeMappings || {};
    const allIssueTypes = new Set([...Object.keys(baseMappings), ...Object.keys(currMappings)]);

    for (const issueType of [...allIssueTypes].sort()) {
      const before = baseMappings[issueType];
      const after = currMappings[issueType];
      if (before !== after) {
        changes.push({
          category: 'WORKFLOW_MAPPING_CHANGED',
          severity: 'HIGH',
          target: `${ws.name || id} :: ${issueType}`,
          detail: `Issue type mapping changed from "${before ?? 'none'}" to "${after ?? 'none'}".`,
        });
      }
    }
  }

  for (const [id, ws] of baseWfMap.entries()) {
    if (!currWfMap.has(id)) {
      changes.push({
        category: 'WORKFLOW_SCHEME_REMOVED',
        severity: 'MEDIUM',
        target: ws.name || id,
        detail: `Workflow scheme "${ws.name || id}" was removed.`,
      });
    }
  }

  // 3. Project scheme assignments
  const baseProjMap = new Map((baseline.projects || []).map((p) => [p.key, p]));
  const currProjMap = new Map((current.projects || []).map((p) => [p.key, p]));

  for (const [key, proj] of currProjMap.entries()) {
    if (!baseProjMap.has(key)) continue;
    const baseProj = baseProjMap.get(key);

    if (baseProj.permissionSchemeId !== proj.permissionSchemeId) {
      changes.push({
        category: 'PROJECT_PERMISSION_SCHEME_CHANGED',
        severity: 'HIGH',
        target: key,
        detail: `Project ${key} permissionSchemeId changed from "${baseProj.permissionSchemeId ?? 'none'}" to "${proj.permissionSchemeId ?? 'none'}".`,
      });
    }

    if (baseProj.workflowSchemeId !== proj.workflowSchemeId) {
      changes.push({
        category: 'PROJECT_WORKFLOW_SCHEME_CHANGED',
        severity: 'MEDIUM',
        target: key,
        detail: `Project ${key} workflowSchemeId changed from "${baseProj.workflowSchemeId ?? 'none'}" to "${proj.workflowSchemeId ?? 'none'}".`,
      });
    }
  }

  const criticalChanges = changes.filter((c) => c.severity === 'CRITICAL').length;
  const highChanges = changes.filter((c) => c.severity === 'HIGH').length;

  return {
    hasBaseline: true,
    hasDrift: changes.length > 0,
    totalChanges: changes.length,
    criticalChanges,
    highChanges,
    changes,
  };
}
