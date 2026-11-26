export function matchingAdvisoryFindings(findings, original) {
  if (!Array.isArray(findings) || !original || typeof original !== "object") return [];
  return findings.filter(item => {
    const sameIdentity = (original.id && item?.id === original.id)
      || (original.advisoryId && item?.advisoryId === original.advisoryId);
    return Boolean(sameIdentity && item?.package === original.package);
  });
}

export function advisoryFindingEvidence(findings) {
  return findings.map(item => ({
    id: item.id || null,
    advisoryId: item.advisoryId || null,
    ecosystem: item.ecosystem || null,
    package: item.package || null,
    version: item.version || null,
    manifest: item.manifest || null,
    lockfilePath: item.lockfilePath || null,
    dependencyChains: Array.isArray(item.dependencyChains) ? item.dependencyChains : [],
    locations: Array.isArray(item.locations) ? item.locations : []
  }));
}
