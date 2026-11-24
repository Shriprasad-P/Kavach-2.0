const FALSE_VALUES = new Set(["", "0", "false", "off", "no"]);

function enabled(value, fallback = false) {
  if (value == null || String(value).trim() === "") return fallback;
  return !FALSE_VALUES.has(String(value).trim().toLowerCase());
}

export function readFeatureFlags(env = process.env) {
  return Object.freeze({
    advancedDetection: enabled(env.KAVACH_ADVANCED_DETECTION),
    semgrep: enabled(env.KAVACH_SEMGREP),
    attackPathExplorer: enabled(env.KAVACH_ATTACK_PATH_EXPLORER),
    aiFixAgent: enabled(env.KAVACH_AI_FIX_AGENT, true),
    adkBridge: enabled(env.KAVACH_ADK_BRIDGE, true)
  });
}
