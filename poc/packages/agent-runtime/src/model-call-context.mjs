/**
 * Model-call telemetry: the role and Task on whose behalf a model call is made,
 * propagated through the async call chain of one ADK run. Measurement only:
 * it never carries credentials, prompts or authority, and nothing reads it to
 * take a decision. Plain JavaScript so that the console can import it without
 * TypeScript type stripping.
 * @typedef {{readonly role: string, readonly task_id: string | null}} ModelCallContext
 */
import {AsyncLocalStorage} from "node:async_hooks";

/** @type {AsyncLocalStorage<ModelCallContext>} */
export const modelCallContext = new AsyncLocalStorage();
/** @returns {ModelCallContext | undefined} */
export const currentModelCallContext = () => modelCallContext.getStore();
