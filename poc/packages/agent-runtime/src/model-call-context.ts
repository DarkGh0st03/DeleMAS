/**
 * Model-call telemetry: the role and Task on whose behalf a model call is made,
 * propagated through the async call chain of one ADK run. Measurement only:
 * it never carries credentials, prompts or authority, and nothing reads it to
 * take a decision.
 */
import {AsyncLocalStorage} from "node:async_hooks";

export interface ModelCallContext {readonly role: string; readonly task_id: string | null;}
export const modelCallContext = new AsyncLocalStorage<ModelCallContext>();
export const currentModelCallContext = (): ModelCallContext | undefined => modelCallContext.getStore();
