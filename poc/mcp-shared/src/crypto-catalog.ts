/**
 * Opt-in cryptographic MCP surface. Nothing in the request grants authority:
 * the private worker resolves a previously trusted Gateway challenge by ID.
 */
export interface CreatePresentationArgs {request_id:string}

export function parseCreatePresentationArgs(raw:unknown):CreatePresentationArgs {
  if (raw===null || typeof raw!=="object" || Array.isArray(raw)) {
    throw new Error("invalid_tool_arguments");
  }
  const v=raw as Record<string,unknown>;
  if (Object.keys(v).length!==1 || !Object.hasOwn(v,"request_id") ||
      typeof v.request_id!=="string" || v.request_id.trim()!==v.request_id ||
      v.request_id.length<1 || v.request_id.length>256 ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]*$/u.test(v.request_id)) {
    throw new Error("invalid_tool_arguments");
  }
  return {request_id:v.request_id};
}
