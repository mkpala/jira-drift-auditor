import api, { route } from '@forge/api';

const MAX_PROJECTS_FOR_SCHEME_LOOKUP = 25;

async function safeGetJson(pathRoute, label, warnings) {
  try {
    let response = await api.asApp().requestJira(pathRoute, {
      headers: { Accept: 'application/json' },
    });
    if ((response.status === 401 || response.status === 403) && typeof api.asUser === 'function') {
      try {
        const userResp = await api.asUser().requestJira(pathRoute, {
          headers: { Accept: 'application/json' },
        });
        if (userResp.ok) {
          return await userResp.json();
        }
        response = userResp;
      } catch {
        // Headless scheduledTrigger runs have no user context; fall through to app warning.
      }
    }
    if (!response.ok) {
      warnings.push(`${label}: HTTP ${response.status} (${response.statusText || 'request denied'})`);
      return null;
    }
    return await response.json();
  } catch (err) {
    warnings.push(`${label}: ${err?.message || 'unexpected error'}`);
    return null;
  }
}

/**
 * Collects permission schemes, workflow schemes, project assignments, and audit records
 * directly from the tenant's Jira Cloud REST API v3 (zero external egress).
 *
 * @returns {Promise<{
 *   capturedAt: string,
 *   permissionSchemes: Array<object>,
 *   workflowSchemes: Array<object>,
 *   projects: Array<object>,
 *   auditRecords: Array<object>,
 *   warnings: Array<string>
 * }>}
 */
export async function collectJiraSnapshot() {
  const warnings = [];
  const capturedAt = new Date().toISOString();

  const [permData, wfData, projData, auditData] = await Promise.all([
    safeGetJson(route`/rest/api/3/permissionscheme?expand=permissions`, 'Permission schemes', warnings),
    safeGetJson(route`/rest/api/3/workflowscheme?maxResults=50`, 'Workflow schemes', warnings),
    safeGetJson(route`/rest/api/3/project/search?maxResults=50`, 'Projects', warnings),
    safeGetJson(route`/rest/api/3/auditing/record?limit=50`, 'Audit records', warnings),
  ]);

  const permissionSchemes = Array.isArray(permData?.permissionSchemes)
    ? permData.permissionSchemes
    : [];
  const workflowSchemes = Array.isArray(wfData?.values)
    ? wfData.values
    : Array.isArray(wfData)
      ? wfData
      : [];
  const rawProjects = Array.isArray(projData?.values) ? projData.values : [];
  const auditRecords = Array.isArray(auditData?.records) ? auditData.records : [];

  if (rawProjects.length > MAX_PROJECTS_FOR_SCHEME_LOOKUP) {
    warnings.push(
      `Project scheme lookup capped to first ${MAX_PROJECTS_FOR_SCHEME_LOOKUP} of ${rawProjects.length} projects to stay within Forge timeout.`,
    );
  }

  const projectsToInspect = rawProjects.slice(0, MAX_PROJECTS_FOR_SCHEME_LOOKUP);
  const projectSchemeResults = await Promise.all(
    projectsToInspect.map(async (proj) => {
      const [pScheme, wScheme] = await Promise.all([
        safeGetJson(
          route`/rest/api/3/project/${proj.key}/permissionscheme`,
          `Project ${proj.key} permission scheme`,
          warnings,
        ),
        safeGetJson(
          route`/rest/api/3/workflowscheme/project?projectId=${proj.id}`,
          `Project ${proj.key} workflow scheme`,
          warnings,
        ),
      ]);

      const wfAssignment = Array.isArray(wScheme?.values) ? wScheme.values[0] : null;
      return {
        id: String(proj.id ?? ''),
        key: String(proj.key || ''),
        name: String(proj.name || ''),
        permissionSchemeId: pScheme?.id != null ? String(pScheme.id) : null,
        workflowSchemeId: wfAssignment?.workflowScheme?.id != null
          ? String(wfAssignment.workflowScheme.id)
          : null,
      };
    }),
  );

  const remainingProjects = rawProjects.slice(MAX_PROJECTS_FOR_SCHEME_LOOKUP).map((proj) => ({
    id: String(proj.id ?? ''),
    key: String(proj.key || ''),
    name: String(proj.name || ''),
    permissionSchemeId: null,
    workflowSchemeId: null,
  }));

  return {
    capturedAt,
    permissionSchemes,
    workflowSchemes,
    projects: [...projectSchemeResults, ...remainingProjects],
    auditRecords,
    warnings,
  };
}
