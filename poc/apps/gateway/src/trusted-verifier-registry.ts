/**
 * Closed set of trusted verifiers, one concrete class per delegation mechanism.
 *
 * Classification: COMMON INFRASTRUCTURE (anti-downgrade guard).
 *
 * The Gateway's effect executors must only be reached through a concrete
 * native verifier, never through a synthetic, mock or injected one. On the
 * standalone implementation this is `verifier instanceof DirectCoreRustVerifier`.
 * On the comparison platform each Gateway instance belongs to ONE session and
 * carries the verifier of that session's mechanism:
 *
 *   delemas   DirectCoreRustVerifier (unchanged)
 *   capagent  CapAgentVerifier
 *
 * There is no process-wide selection: the mechanism of a Gateway instance is
 * fixed by the trusted owner when it builds the instance (`verifier_mode` in
 * the Gateway configuration) and the runtime refuses a verifier of another
 * class. A presentation is therefore only ever interpreted by the verifier of
 * its session's mechanism; no verifier falls back to the other one.
 */
import {DirectCoreRustVerifier} from "./direct-core-verifier.ts";
import {CapAgentVerifier} from "./capagent-verifier.ts";
import {assertDelegationMechanism}
 from "../../../packages/plan-contracts/src/delegation-mechanisms.mjs";

export type DelegationMechanism="delemas"|"capagent";
export type VerifierMode="core-rust"|"capagent";

/** Verifier mode label that a Gateway configuration of this mechanism carries. */
export function verifierModeOf(mechanism:DelegationMechanism):VerifierMode{
  return assertDelegationMechanism(mechanism)==="capagent"?"capagent":"core-rust";
}

/** Mechanism of a concrete trusted verifier; undefined for anything else. */
export function mechanismOfVerifier(verifier:unknown):DelegationMechanism|undefined{
  if(verifier instanceof DirectCoreRustVerifier)return "delemas";
  if(verifier instanceof CapAgentVerifier)return "capagent";
  return undefined;
}

/** True only for one of the two concrete native verifiers (no duck typing,
 * no subclass registration). Each Gateway instance additionally pins the
 * class to its configured mechanism (runtime.ts). */
export function isTrustedNativeVerifier(
  verifier:unknown
):verifier is DirectCoreRustVerifier|CapAgentVerifier{
  return mechanismOfVerifier(verifier)!==undefined;
}

/** True when the verifier is the concrete class of the configured mode. */
export function verifierMatchesMode(verifier:unknown,mode:unknown):boolean{
  const mechanism=mechanismOfVerifier(verifier);
  return mechanism!==undefined&&mode===verifierModeOf(mechanism);
}

let capagentFactory:(()=>CapAgentVerifier)|undefined;

/**
 * Trusted owner only, once per process: how CapAgent verifiers are built.
 * They share the provider's reference roots (C0), which live in the trusted
 * owner process next to the Gateway (CapAgent trust model: the resource
 * provider is the root of authority). Registration does not select CapAgent
 * for anything; it only makes it available to sessions that chose it.
 */
export function registerCapAgentVerifierFactory(factory:()=>CapAgentVerifier):void{
  if(capagentFactory!==undefined||typeof factory!=="function")
    throw Error("CapAgent verifier factory registration denied");
  capagentFactory=factory;
}

/** Whether this process can serve CapAgent sessions. */
export function capAgentVerifierAvailable():boolean{return capagentFactory!==undefined;}

/**
 * Verifier for one trusted Gateway instance of a session. With "delemas" this
 * is exactly the native Rust loader of the standalone implementation.
 */
export function createMechanismVerifier<T>(
  mechanism:DelegationMechanism,loadNativeDelemas:()=>T
):T|CapAgentVerifier{
  if(assertDelegationMechanism(mechanism)==="delemas")return loadNativeDelemas();
  if(!capagentFactory)throw Error("CapAgent verifier not provisioned by the trusted owner");
  const verifier=capagentFactory();
  if(!(verifier instanceof CapAgentVerifier))throw Error("CapAgent verifier factory invalid");
  return verifier;
}
