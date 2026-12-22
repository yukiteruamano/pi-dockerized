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
 * Create a budget for one call. An override must be a finite non-negative
 * number: `NaN`, a non-finite value, a negative or a non-numeric override
 * would make `total > limits[kind]` never true and switch the cap off, so
 * anything else keeps the default limit (the stricter cap). Zero stays a
 * valid cap (a single charge exceeds it).
 * @param {Partial<Record<keyof typeof LIMITS, number>>} [overrides]
 */
export function createBudget(overrides = {}) {
  const limits = { ...LIMITS };
  if (overrides && typeof overrides === "object") {
    for (const [kind, value] of Object.entries(overrides)) {
      if (kind in LIMITS && typeof value === "number" && Number.isFinite(value) && value >= 0) {
        limits[kind] = value;
      }
    }
  }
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
