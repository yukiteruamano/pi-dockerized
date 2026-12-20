// pi-security-guard — one guard for every session of the process.
//
// Pi runs extensions per session, and a session can be created without them:
// pi-subagents starts an `isolated` subagent (most of rpiv-pi's agents) with
// `noExtensions`, an agent definition can list or exclude extensions, and any
// extension may build its own resource loader. Such a session has no
// `tool_call` handler of the guard: its bash and file tools would run
// unchecked.
//
// So the guard also wraps the one function every session calls before a tool
// runs, model-issued or nested (codemode): AgentSession.prototype
// ._beforeToolCall of the SDK instance Pi hands its extensions. The wrapper
// runs the original first (the `tool_call` handlers, which may still change
// the input in place), then judges the final input, whatever the session
// loaded. The guard's own handler leaves a covered call to the wrapper, so a
// call is judged once.
//
// `_beforeToolCall` is not a documented API. When it is missing (a later Pi)
// the handler keeps judging the sessions that load the guard, the tools that
// start a subagent are refused (index.ts) and the launcher's end-to-end check
// (e2e-check.mjs: a canary in a session without extensions) stops the launch.
//
// The same state shares the dialog: a subagent session has no UI, so a
// question it raises is put to the user through the session that has one, one
// dialog at a time.
//
// State lives on globalThis under a registered symbol: Pi loads an extension
// module once per session (no module cache), each with its own module scope.
// Extensions run in this process with the user's permissions; this state is
// no boundary against them, nor is anything else in the guard.

import { footerForIntent } from "./rules.mjs";

const KEY = Symbol.for("pi-security-guard.process");

/** The process-wide state (created on first use). */
export function processState() {
  globalThis[KEY] ??= {
    hooked: false,
    hookError: "",
    // Inputs the wrapper is about to judge: the handler skips them.
    covered: new WeakSet(),
    // The function that judges a call: (event, ctx) => verdict | undefined.
    judge: undefined,
    // The newest context of a session with a dialog.
    uiCtx: undefined,
    // Dialogs run one at a time.
    queue: Promise.resolve(),
    // Tools the user approved for the rest of the session.
    sessionAllowed: new Set(),
    started: false,
  };
  return globalThis[KEY];
}

/** True when the process-wide hook will judge this input after the handlers. */
export const coveredByHook = (input) =>
  input !== null && typeof input === "object" && processState().covered.has(input);

/** Remember a context whose session can show a dialog. */
export function rememberUi(ctx) {
  try {
    if (ctx?.hasUI && typeof ctx.ui?.confirm === "function") processState().uiCtx = ctx;
  } catch {
    // a stale context: nothing to remember
  }
}

/** The dialog to ask through: the session's own, else the process's. */
function dialog(ctx) {
  const usable = (candidate) => {
    try {
      return candidate?.hasUI && typeof candidate.ui?.confirm === "function" ? candidate.ui : undefined;
    } catch {
      return undefined; // a context of a session that is gone
    }
  };
  const own = usable(ctx);
  if (own) return { ui: own, own: true };
  const shared = usable(processState().uiCtx);
  return shared ? { ui: shared, own: false } : undefined;
}

/** True when the session has no dialog of its own but the process has one. */
export function isSubSession(ctx) {
  const found = dialog(ctx);
  return found !== undefined && !found.own;
}

/**
 * Put a question to the user. `choices` adds a "for this session" answer.
 * Returns "approved", "session", "declined" or "no-dialog".
 * @param {any} ctx
 * @param {{ title: string, message: string, sessionChoice?: string }} question
 */
export function askUser(ctx, { title, message, sessionChoice }) {
  const state = processState();
  const run = async () => {
    const found = dialog(ctx);
    if (!found) return "no-dialog";
    const text = found.own ? message : `${message}\n\n(asked by a subagent session)`;
    try {
      if (sessionChoice && typeof found.ui.select === "function") {
        const once = "Allow once";
        const deny = "Deny";
        const choice = await found.ui.select(`${title}\n${text}`, [once, sessionChoice, deny]);
        if (choice === once) return "approved";
        return choice === sessionChoice ? "session" : "declined";
      }
      return (await found.ui.confirm(title, text)) === true ? "approved" : "declined";
    } catch {
      return "declined";
    }
  };
  const answer = state.queue.then(run, run);
  // The queue never rejects and never keeps an answer alive.
  state.queue = answer.then(
    () => undefined,
    () => undefined,
  );
  return answer;
}

const sessionId = (session) => {
  try {
    const id = session?.sessionManager?.getSessionId?.();
    return typeof id === "string" ? id : "";
  } catch {
    return "";
  }
};

/** The session id a context belongs to, or "". */
export const contextSession = (ctx) => sessionId(ctx);

/**
 * Wrap the SDK's pre-tool hook so `judge` sees every tool call of every
 * session in the process. Idempotent. `sdk` is the module Pi gives its
 * extensions (`@earendil-works/pi-coding-agent`). Returns whether the hook is
 * in place.
 * @param {any} sdk
 * @param {(event: any, ctx: any) => Promise<any>} judge
 */
export function installProcessHook(sdk, judge) {
  const state = processState();
  // The first guard loaded judges for the process: later sessions load the
  // same files with the same environment.
  state.judge ??= judge;
  if (state.hooked) return true;
  const proto = sdk?.AgentSession?.prototype;
  const original = proto?._beforeToolCall;
  if (typeof original !== "function") {
    state.hookError = sdk
      ? "this Pi has no AgentSession._beforeToolCall to wrap"
      : "the Pi SDK cannot be imported from the guard";
    return false;
  }
  const blocked = (reason) => ({ block: true, reason });
  proto._beforeToolCall = async function guardedBeforeToolCall(context, parentToolCallId) {
    const args = context?.args;
    const coverable = args !== null && typeof args === "object";
    if (coverable) state.covered.add(args);
    const result = await original.call(this, context, parentToolCallId);
    if (result?.block) return result;
    let verdict;
    try {
      let ctx;
      try {
        ctx = this._extensionRunner?.createContext?.();
      } catch {
        ctx = undefined;
      }
      ctx ??= { cwd: this._cwd, hasUI: false, sessionManager: this.sessionManager };
      verdict = await state.judge(
        {
          type: "tool_call",
          toolName: context?.toolCall?.name,
          toolCallId: context?.toolCall?.id,
          ...(parentToolCallId ? { parentToolCallId } : {}),
          input: args,
        },
        ctx,
      );
    } catch (error) {
      // Fail closed: a guard that cannot judge must not wave the call through.
      verdict = blocked(`Blocked by pi-dockerized security policy: guard error (${error?.message ?? error})\n\n${footerForIntent("stop_and_explain")}`);
    }
    return verdict?.block ? verdict : result;
  };
  proto._beforeToolCall.piSecurityGuard = true;
  state.hooked = true;
  state.hookError = "";
  return true;
}
