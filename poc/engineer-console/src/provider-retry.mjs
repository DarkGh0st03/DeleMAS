/**
 * Bounded retry of ONE model inference request after a transient provider
 * unavailability, for every phase of a paid session.
 *
 *   budget layer (one call claim, 180 s per call, STOP) -> THIS layer ->
 *   provider observer (one record per physical attempt) -> provider model
 *   (Google ADK Gemini, or the Claude ADK adapter)
 *
 * Retryable, per provider (nothing else is):
 *   Gemini  HTTP 503 UNAVAILABLE (unchanged)
 *   Claude  HTTP 529 overloaded_error, unless the API says x-should-retry: false
 *
 * Neither Google ADK, @google/genai nor the Claude adapter retries on this
 * path (ADK passes no retryOptions; the Anthropic SDK runs with maxRetries 0),
 * so this is the only retry layer. It re-sends only the same request, and
 * only when the failed attempt produced no response at all: no tool call,
 * Gateway operation, write-set, credential, Runner execution or pull request
 * is ever repeated, because none of them can have started from a request that
 * returned nothing. Quota and rate limits, authentication, billing, invalid
 * requests, refusals, internal errors, network errors and time-outs are not
 * retried.
 *
 * The retries run inside the caller's budget claim and deadline: the call,
 * token and per-call time limits are unchanged, and STOP or the deadline end
 * the wait at once. Physical attempts and retries are counted separately and
 * reported without prompts, contents or keys.
 */
import {BaseLlm} from "@google/adk";

/** Waits before the 1st, 2nd and 3rd retry. */
export const PROVIDER_RETRY_DELAYS_MS = Object.freeze([2000, 4000, 8000]);
/** Retries allowed in one whole session, across all roles and calls. */
export const SESSION_MAX_PROVIDER_RETRIES = 24;

const API_STATUS = /"status"\s*:\s*"([A-Z_]+)"/u;
const API_CODE = /"code"\s*:\s*(\d{3})/u;

/**
 * Provider error category from the HTTP status and the provider's error type.
 * Only `provider_unavailable` is retryable.
 */
export function classifyProviderError(error, signal, provider = "gemini") {
  if (provider === "anthropic") return classifyAnthropicError(error, signal);
  if (signal?.aborted || error?.name === "AbortError")
    return {category: "cancelled_or_timeout", retryable: false, http_status: null, api_status: null};
  const message = String(error?.message ?? "");
  const httpStatus = Number.isInteger(error?.status) ? error.status
    : Number.isInteger(error?.code) ? error.code
    : API_CODE.test(message) ? Number(API_CODE.exec(message)[1]) : null;
  const apiStatus = API_STATUS.exec(message)?.[1] ?? null;
  const is = (code, name) => httpStatus === code || apiStatus === name;
  const category =
    is(503, "UNAVAILABLE") ? "provider_unavailable" :
    is(429, "RESOURCE_EXHAUSTED") ? "quota_exhausted" :
    is(401, "UNAUTHENTICATED") || is(403, "PERMISSION_DENIED") ? "authentication" :
    is(400, "INVALID_ARGUMENT") || is(404, "NOT_FOUND") || apiStatus === "FAILED_PRECONDITION" ? "invalid_request" :
    is(500, "INTERNAL") ? "provider_internal" :
    is(504, "DEADLINE_EXCEEDED") ? "provider_timeout" :
    httpStatus === null ? "network_or_unknown" : "provider_error";
  return {category, retryable: category === "provider_unavailable", http_status: httpStatus, api_status: apiStatus};
}

const ANTHROPIC_ERROR_TYPE = /^[a-z_]{1,40}$/u;
/**
 * Claude (Anthropic SDK APIError: status, error.error.type, headers). Only an
 * HTTP 529 overload is retryable, and never against x-should-retry: false.
 * A 429 may be a spend cap that keeps failing, so it is not retried.
 */
function classifyAnthropicError(error, signal) {
  const type = error?.error?.error?.type;
  const apiStatus = typeof type === "string" && ANTHROPIC_ERROR_TYPE.test(type) ? type : null;
  if (signal?.aborted || error?.name === "AbortError" || error?.constructor?.name === "APIUserAbortError")
    return {category: "cancelled_or_timeout", retryable: false, http_status: null, api_status: null};
  const httpStatus = Number.isInteger(error?.status) ? error.status : null;
  const shouldRetry = typeof error?.headers?.get === "function" ? error.headers.get("x-should-retry") : null;
  const timedOut = error?.constructor?.name === "APIConnectionTimeoutError";
  const category =
    httpStatus === 529 || apiStatus === "overloaded_error" ? "provider_unavailable" :
    httpStatus === 429 || httpStatus === 402 || apiStatus === "rate_limit_error" || apiStatus === "billing_error"
      ? "quota_exhausted" :
    httpStatus === 401 || httpStatus === 403 ? "authentication" :
    [400, 404, 409, 413, 422].includes(httpStatus) ? "invalid_request" :
    httpStatus === 504 || apiStatus === "timeout_error" || timedOut ? "provider_timeout" :
    httpStatus !== null && httpStatus >= 500 ? "provider_internal" :
    httpStatus === null ? "network_or_unknown" : "provider_error";
  return {category, retryable: category === "provider_unavailable" && shouldRetry !== "false",
    http_status: httpStatus, api_status: apiStatus};
}

const PROVIDER_NAMES = {gemini: {model: "Gemini", vendor: "Google"}, anthropic: {model: "Claude", vendor: "Anthropic"}};

/** Short, non-secret description for the console (no provider text). */
export function describeProviderFailure(failure) {
  const code = [failure?.http_status ? "HTTP " + failure.http_status : null, failure?.api_status]
    .filter(Boolean).join(" ");
  const {model: m, vendor: v} = PROVIDER_NAMES[failure?.provider] ?? PROVIDER_NAMES.gemini;
  const what = {
    provider_unavailable: `${m} was temporarily unavailable`,
    quota_exhausted: `the ${m} quota is exhausted`,
    authentication: `${v} rejected the ${m} key`,
    invalid_request: `${m} rejected the request as invalid`,
    provider_internal: `${m} returned an internal error`,
    provider_timeout: `${m} did not answer in time`,
    cancelled_or_timeout: `the ${m} call was cancelled or reached its time limit`,
    network_or_unknown: `${m} could not be reached`,
    provider_error: `${m} returned an error`
  }[failure?.category] ?? `${m} returned an error`;
  const retries = failure?.retries ? ` after ${failure.retries} automatic ${failure.retries === 1 ? "retry" : "retries"}` : "";
  return `${what}${code ? ` (${code})` : ""}${retries}`;
}

function abortError() {
  return Object.assign(Error("Gemini retry wait cancelled"), {name: "AbortError"});
}
export function abortableSleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(abortError()); return; }
    const onAbort = () => { clearTimeout(timer); reject(abortError()); };
    const timer = setTimeout(() => { signal?.removeEventListener("abort", onAbort); resolve(); }, ms);
    signal?.addEventListener("abort", onAbort, {once: true});
  });
}

/** Retry state shared by every model of ONE session. */
export function createProviderRetryState({maxRetries = SESSION_MAX_PROVIDER_RETRIES} = {}) {
  return {retries: 0, attempts: 0, recovered: 0, failures: 0, maxRetries};
}

export class TransientProviderRetryModel extends BaseLlm {
  #delegate; #phase; #record; #state; #sleep; #delays; #provider;
  constructor({delegate, phase, record = () => {}, state = createProviderRetryState(),
    sleep = abortableSleep, delays = PROVIDER_RETRY_DELAYS_MS, provider = "gemini"}) {
    if (!(delegate instanceof BaseLlm)) throw Error("Provider retry needs a model delegate");
    if (!Object.hasOwn(PROVIDER_NAMES, provider)) throw Error("Provider retry needs a known provider");
    super({model: delegate.model});
    this.#delegate = delegate; this.#phase = phase; this.#record = record; this.#provider = provider;
    this.#state = state; this.#sleep = sleep; this.#delays = delays;
  }
  async *generateContentAsync(request, stream, signal) {
    // The same request each attempt: undo anything a failed attempt appended.
    const contentCount = Array.isArray(request?.contents) ? request.contents.length : null;
    for (let retry = 0; ; retry++) {
      if (contentCount !== null) request.contents.length = contentCount;
      this.#state.attempts++;
      let yielded = false;
      try {
        for await (const response of this.#delegate.generateContentAsync(request, stream, signal)) {
          yielded = true;
          yield response;
        }
        if (retry > 0) {
          this.#state.recovered++;
          this.#record({event: "provider_recovered", provider: this.#provider, phase: this.#phase, attempts: retry + 1});
        }
        return;
      } catch (error) {
        const failure = {provider: this.#provider, ...classifyProviderError(error, signal, this.#provider),
          attempts: retry + 1, retries: retry};
        // A partial answer may already have been processed: never re-send.
        const reason = yielded ? "partial_response" : !failure.retryable ? "not_retryable"
          : retry >= this.#delays.length ? "retries_exhausted"
          : this.#state.retries >= this.#state.maxRetries ? "session_retry_limit" : null;
        if (reason === null) {
          const delay = this.#delays[retry];
          this.#state.retries++;
          this.#record({event: "provider_retry", phase: this.#phase, ...failure,
            retry: retry + 1, max_retries: this.#delays.length, delay_ms: delay});
          try { await this.#sleep(delay, signal); }
          catch {
            this.#fail({...failure, category: "cancelled_or_timeout", retryable: false,
              reason: "cancelled_during_backoff", previous_category: failure.category}, error);
          }
          if (signal?.aborted)
            this.#fail({...failure, category: "cancelled_or_timeout", retryable: false,
              reason: "cancelled_during_backoff", previous_category: failure.category}, error);
          continue;
        }
        this.#fail({...failure, reason}, error);
      }
    }
  }
  #fail(failure, error) {
    this.#state.failures++;
    this.#record({event: "provider_failed", phase: this.#phase, ...failure});
    // Same error object, annotated for the layers above (not enumerable).
    try { Object.defineProperty(error, "providerFailure", {value: Object.freeze({...failure}), configurable: true}); }
    catch { /* frozen error: the record above already carries the details */ }
    throw error;
  }
  connect() { throw Error("Streaming connections are disabled"); }
}
