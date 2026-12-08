/**
 * The only Gemini model the paid path is validated with. The cost rates, the
 * free preflight check, the console and ADK defaults and the tuned
 * Orchestrator decision settings (per-call timeout, LOW thinking) all key on
 * this exact name; compose.yaml and .env.example default to it.
 */
export const VALIDATED_GEMINI_MODEL = "gemini-3.8-flash";
