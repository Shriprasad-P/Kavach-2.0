const FALSE_VALUES = new Set(["", "0", "false", "off", "no"]);

function enabled(value) {
  if (value == null) return false;
  return !FALSE_VALUES.has(String(value).trim().toLowerCase());
}

export function readFeatureFlags(env = process.env) {
  return Object.freeze({
    advancedDetection: enabled(env.KAVACH_ADVANCED_DETECTION),
    semgrep: enabled(env.KAVACH_SEMGREP),
    attackPathExplorer: enabled(env.KAVACH_ATTACK_PATH_EXPLORER),
    aiFixAgent: enabled(env.KAVACH_AI_FIX_AGENT),
    adkBridge: enabled(env.KAVACH_ADK_BRIDGE)
  });
}
