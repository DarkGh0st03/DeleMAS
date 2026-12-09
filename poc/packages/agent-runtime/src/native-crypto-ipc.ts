/**
 * Typed, owner-private facade for the ONE shared Rust IPC wire.
 * Both this Agent port and the private MCP subprocess use
 * the same bounded native client. Never expose the bearer to ADK.
 */
import {invokeNativeCryptoWire}
 from "../../../mcp-shared/src/native-rust-transport.mjs";
import {walletSocketEnvKey}
 from "../../plan-contracts/src/delegation-mechanisms.mjs";

export async function invokeNativeCrypto(
 config:{socketPath:string;token:string;timeoutMs?:number},
 operation:"issue_child"|"create_presentation"|"store_credential"|"read_issued_root"|"read_credential_status",
 body:unknown
):Promise<unknown>{
 return invokeNativeCryptoWire(config,operation,body);
}

/**
 * Socket of the per-role WALLET of the session's delegation mechanism,
 * holding only that role's signing key (DeleMAS: DELEMAS_WALLET_SOCKET_<ROLE>;
 * CapAgent: DELEMAS_CAPAGENT_WALLET_SOCKET_<ROLE>; set by the trusted owner
 * when it starts the wallets). The mechanism is the trusted session value
 * passed by the owner, never a model, A2A or Task input. Without per-role
 * wallets (historical/offline DeleMAS setups) the shared native runtime
 * socket is used; there is no such fallback for CapAgent and none from one
 * mechanism to the other.
 */
export function roleWalletSocket(role:string,mechanism:string="delemas"):string|undefined{
 if(typeof role!=="string"||!/^[a-z][a-z0-9_-]{0,23}$/u.test(role))return undefined;
 if(mechanism!=="delemas"&&mechanism!=="capagent")return undefined;
 const own=process.env[walletSocketEnvKey(role,mechanism)];
 return mechanism==="capagent"?own:own??process.env.ADAPTER_ENGINEER_NATIVE_SOCKET;
}
