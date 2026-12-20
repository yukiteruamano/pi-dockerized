// pi-security-guard — per-call analysis budget.
//
// Bounds the work one tool call may cause across nested shell forms, derived
// commands (awk/xargs/parallel/inline interpreter code) and tool values. A
// budget that runs out fails closed: the call is refused as
// `backstop/analysis-limit`. Defaults keep the existing coarse caps; tests
// pass smaller limits through evaluateToolCall's `budget` option.

export const LIMITS = Object.freeze({
  nestedForms: 256,
  nestedText: 256 * 1024,
  derivedCommands: 32,
});

/**
 * Create a budget for one call.
 * @param {Partial<Record<keyof typeof LIMITS, number>>} [overrides]
 */
export function createBudget(overrides = {}) {
  const limits = { ...LIMITS, ...overrides };
  const used = {};
  let exceeded;
  return {
    limits,
    used,
    get exceeded() {
      return exceeded;
    },
    /** Charge units of a kind; false (and `exceeded` set) once over its cap. */
    charge(kind, units = 1) {
      if (exceeded) return false;
      if (!(kind in limits)) return true;
      const total = (used[kind] ?? 0) + units;
      used[kind] = total;
      if (total > limits[kind]) {
        exceeded = { kind, limit: limits[kind], used: total };
        return false;
      }
      return true;
    },
    remaining(kind) {
      if (!(kind in limits)) return Infinity;
      return Math.max(0, limits[kind] - (used[kind] ?? 0));
    },
  };
}
