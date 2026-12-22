/**
 * Evaluates Atlassian Marketplace license access for the Forge runtime.
 *
 * @param {{ isActive?: boolean, billingPeriod?: string } | undefined | null} licenseObj
 * @param {string} [environmentType='PRODUCTION']
 * @returns {{ allowed: boolean, mode: string, reason: string }}
 */
export function evaluateLicense(licenseObj, environmentType = 'PRODUCTION') {
  const env = String(environmentType || 'PRODUCTION').toUpperCase();

  if (env !== 'PRODUCTION' && !licenseObj) {
    return {
      allowed: true,
      mode: 'development',
      reason: 'Non-production environment (development/staging)',
    };
  }

  if (licenseObj && licenseObj.isActive === true) {
    return {
      allowed: true,
      mode: licenseObj.billingPeriod || 'active',
      reason: 'Active Marketplace license',
    };
  }

  if (!licenseObj) {
    return {
      allowed: false,
      mode: 'unlicensed',
      reason: 'No active Atlassian Marketplace license detected.',
    };
  }

  return {
    allowed: false,
    mode: 'inactive',
    reason: 'Marketplace license is inactive or trial has expired.',
  };
}
