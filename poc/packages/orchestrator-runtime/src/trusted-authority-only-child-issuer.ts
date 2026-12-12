import {giteaPermissionCovers}
 from "../../plan-contracts/src/gitea-permission-containment.mjs";
/**
 * owner-only Child DC issuance tied to Engineer-signed authority
 * and the Coordinator's immutable, already registered Task/epoch.
 *
 * The crypto port MUST point to the SAME native Rust issuer as Engineer.
 * NO HTTP Adapter fallback, public request handler, A2A route, or model tool.
 * An issued credential does not activate Gateway execution.
 */
import {createHash} from "node:crypto";
import {createOwnerPrivateChildMcpSession}
 from "../../../mcp-shared/src/owner-private-child-mcp.ts";
import {createOwnerPrivateInterprocessMcpSession}
 from "../../../mcp-shared/src/owner-private-crypto-stdio.ts";
import {isDeepStrictEqual} from "node:util";
import type {IssuedDelegationCredential} from "./trusted-credential-contracts.ts";
import {canonicalInstantMs} from "./credential-validity.ts";
/** The signed Child's own validity (canonical, derived from its authenticated
 * issuedAtNs/expiresAtNs) is ordered and does not outlive `boundMs`. */
function withinBound(signed:IssuedDelegationCredential,boundMs:number):boolean{
 try{
  const from=canonicalInstantMs(signed.validFrom,"floor");
  const until=canonicalInstantMs(signed.validUntil,"ceil");
  return Number.isSafeInteger(boundMs)&&from<=until&&until<=boundMs;
 }catch{return false;}
}
import type {RootParameters} from "./trusted-engineer-authority.ts";
import type {DelegatedPermission} from "./delegated-permission.ts";
import type {TrustedChildCryptographyPort,ExactTrustedChildIssuance}
 from "./trusted-child-crypto-port.ts";
import {TrustedAuthorityOnlyExecutionCoordinator} from
 "./trusted-authority-only-execution-coordinator.ts";
import {DurableAuthorityOnlyChildJournal} from "./trusted-authority-only-child-journal.ts";
import {SPECIALIST_ROLES} from "../../plan-contracts/src/agent-roles.mjs";

const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const ROLE=new Set(SPECIALIST_ROLES);
const EXTRA_ROLE=/^[a-z][a-z0-9_-]{0,23}$/u;
function nativeAdditionalReadRole(id:string,did:string,
 permissions:readonly DelegatedPermission[]):boolean{
 const raw=process.env.ADAPTER_ADDITIONAL_SPECIALISTS??"";
 const provisioned=raw?raw.split(","):[];
 return EXTRA_ROLE.test(id)&&
  ![...SPECIALIST_ROLES,"orchestrator","engineer","gateway",
     "constructor","prototype"].includes(id)&&
  provisioned.length>0&&provisioned.length<=13&&
  new Set(provisioned).size===provisioned.length&&
  provisioned.includes(id)&&
  provisioned.every(role=>EXTRA_ROLE.test(role)&&
   ![...SPECIALIST_ROLES,"orchestrator","engineer","gateway",
      "constructor","prototype"].includes(role))&&
  process.env["ADAPTER_ID_"+id.toUpperCase()]===did&&
  permissions.length===1&&permissions[0]?.operation==="read_file";
}
const PAIR=(p:DelegatedPermission)=>JSON.stringify([p.resource,p.operation]);
const sha=(value:unknown)=>createHash("sha256")
 .update(JSON.stringify(value)).digest("hex");
function fail(reason:string):never{throw Error("Authority-only Child issuer: "+reason);}
export interface VerifiedStagedChild {
 readonly status:"native_child_response_verified_staged";
 readonly session_id:string;readonly task_id:string;
 readonly epoch:number;readonly agent_id:string;readonly agent_did:string;
 readonly root_credential_id:string;readonly credential_id:string;
 readonly authority_digest:string;
 readonly permissions:readonly DelegatedPermission[];
 readonly status_list_credential:string;
 readonly status_list_index:string;
 readonly expires_at:string;
 readonly gateway_execution_authorized:false;
}
export class TrustedAuthorityOnlyChildIssuer {
 readonly #coordinator:TrustedAuthorityOnlyExecutionCoordinator;
 readonly #port:TrustedChildCryptographyPort;
 readonly #journal:DurableAuthorityOnlyChildJournal;
 readonly #nowMs:()=>number;
 /** Trusted owner selects once, never accepted from ADK/A2A/HTTP Task. */
 readonly #mcpTransport:"in-process"|"stdio"|"native-stdio";
 readonly #issued=new Map<string,VerifiedStagedChild>();
 /** Owner-private signed DC, never returned by a Gateway Task receipt. */
 readonly #signedForA2A=new Map<string,IssuedDelegationCredential>();
 readonly #takenForA2A=new Set<string>();
 readonly #attempted=new Set<string>();
 #inFlight=false;
 #failed=false;
 constructor(opts:{
  coordinator:TrustedAuthorityOnlyExecutionCoordinator;
  nativeCryptoPort:TrustedChildCryptographyPort;
  journal:DurableAuthorityOnlyChildJournal;
  nowMs?:()=>number;
  /** Opt-in original owner only; no public Task-selected transport. */
  privateMcpTransport?:"in-process"|"stdio"|"native-stdio";
 }){
  if(!opts||
     !(opts.coordinator instanceof TrustedAuthorityOnlyExecutionCoordinator)||
     !(opts.journal instanceof DurableAuthorityOnlyChildJournal)||
     opts.nativeCryptoPort?.kind!=="rust-native"||
     typeof opts.nativeCryptoPort.issueChild!=="function"||
     (opts.privateMcpTransport!==undefined&&
      opts.privateMcpTransport!=="in-process"&&
      opts.privateMcpTransport!=="stdio"&&
      opts.privateMcpTransport!=="native-stdio")||
     (opts.privateMcpTransport==="native-stdio"&&
      typeof opts.nativeCryptoPort.issueChildViaPrivateMcp!=="function"))
   fail("trusted Coordinator, native Rust issuer and private journal required");
  this.#coordinator=opts.coordinator;
  this.#port=opts.nativeCryptoPort;
  this.#journal=opts.journal;
  this.#nowMs=opts.nowMs??Date.now;
  this.#mcpTransport=opts.privateMcpTransport??"in-process";
 }
 /** Projection for a separately authenticated, owner-only Gateway binder. */
 assertTrustedIssuedChild(taskId:string,coordinator:TrustedAuthorityOnlyExecutionCoordinator)
  :VerifiedStagedChild{
  if(this.#failed||coordinator!==this.#coordinator)
   fail("Child issuer not bound to live trusted Coordinator");
  const row=this.#coordinator.assertTrustedGatewayRegisteredTask(taskId);
  const active=this.#coordinator.assertTrustedGatewayAuthorityBinding();
  const child=this.#issued.get(taskId);
  if(!child||child.session_id!==active.session_id||
     child.root_credential_id!==active.root_credential_id||
     child.authority_digest!==active.authority_digest||
     child.epoch!==row.epoch||child.agent_did!==row.agent_did||
     child.agent_id!==row.agent_id||
     !isDeepStrictEqual(child.permissions,row.permissions)||
     this.#nowMs()>=Date.parse(child.expires_at))
   fail("no valid native-acknowledged Child for trusted Task");
  return Object.freeze({...child,permissions:Object.freeze(structuredClone(child.permissions))});
 }
 /**
  * one-use transfer of the EXACT native-issued signed Child to an
  * owner-side A2A dispatch, after remote Task bind is active.
  * Native signature/credential is NOT an ADK FunctionTool return value.
  * This method is private to the trusted in-process owner and consumes
  * the credential before returning; failure cannot silently reissue it.
  */
 takeTrustedIssuedChildCredential(
  taskId:string,coordinator:TrustedAuthorityOnlyExecutionCoordinator
 ):IssuedDelegationCredential{
  const child=this.assertTrustedIssuedChild(taskId,coordinator);
  if(this.#takenForA2A.has(taskId))
   fail("native signed Child already transferred to trusted A2A");
  this.#takenForA2A.add(taskId); // consume even on malformed cached signed DC
  const signed=this.#signedForA2A.get(taskId);
  this.#signedForA2A.delete(taskId);
  const row=this.#coordinator.assertTrustedGatewayRegisteredTask(taskId);
  if(!signed||signed.id!==child.credential_id||
     signed.credentialSubject?.sub!==child.agent_did||
     !isDeepStrictEqual(signed.credentialSubject?.per,row.permissions)||
     signed.credentialStatus?.statusListCredential!==
       child.status_list_credential||
     signed.credentialStatus?.statusListIndex!==child.status_list_index)
   fail("native signed Child no longer matches approved Task");
  return structuredClone(signed);
 }
 /** Only trusted owner backend supplies fresh Child identity/status metadata.
  * It cannot supply delegatee, scope, parent, root, session, or Task epoch. */
 async issueForRegisteredTask(taskId:string,parameters:RootParameters)
  :Promise<VerifiedStagedChild>{
  if(this.#failed||this.#inFlight)fail("ambiguous or concurrent issuance denied");
  if(typeof taskId!=="string"||!ID.test(taskId)||
     this.#attempted.has(taskId))
   fail("invalid or replayed Task issuance");
  const task=this.#coordinator.assertTrustedGatewayRegisteredTask(taskId);
  const root=this.#coordinator.assertTrustedGatewayAuthorityBinding();
  if(task.session_id!==root.session_id||
     task.root_credential_id!==root.root_credential_id||
     task.authority_digest!==root.authority_digest||
     task.status!=="task_registered_preflight_only"||
     task.child_credential_issued!==false||
     task.gateway_registered!==false||
     task.execution_authorized!==false||
     !(ROLE.has(task.agent_id)||
       nativeAdditionalReadRole(task.agent_id,task.agent_did,task.permissions))||
     !task.agent_did.startsWith("did:")||
     !Array.isArray(task.permissions)||task.permissions.length<1||
     task.permissions.length>128)
   fail("Task does not match live Engineer authority");
  const approved=root.root_permissions;
  if(task.permissions.some(p=>!approved.some(
     grant=>giteaPermissionCovers(grant,p))))
   fail("Task permissions exceed operational root");
  if(!parameters||typeof parameters!=="object"||
     Object.keys(parameters).sort().join(",")!==
      "credential_id,credential_status,validity_seconds"||
     typeof parameters.credential_id!=="string"||
     !ID.test(parameters.credential_id)||
     parameters.credential_id===root.root_credential_id||
     !Number.isSafeInteger(parameters.validity_seconds)||
     parameters.validity_seconds<1||parameters.validity_seconds>7200)
   fail("invalid owner-generated Child identity or validity");
  // Owner deadline from the request instant (the Rust issuance instant,
  // issuedAtNs, is never earlier); the credential's own validity is checked
  // again on the signed output below.
  const now=this.#nowMs();
  const end=now+parameters.validity_seconds*1000;
  if(!Number.isSafeInteger(now)||!Number.isSafeInteger(end)||
     end>Date.parse(root.root_expires_at)||
     end>Date.parse(root.expires_at)||end<=now)
   fail("Child cannot outlive current Engineer operational root");
  const status=parameters.credential_status;
  if(!status||status.type!=="BitstringStatusListEntry"||
     status.statusPurpose!=="revocation"||
     typeof status.statusListCredential!=="string"||
     !/^https:\/\//u.test(status.statusListCredential)||
     typeof status.statusListIndex!=="string"||
     !/^\d{1,12}$/u.test(status.statusListIndex))
   fail("Child requires independent revocable status entry");
  const request:ExactTrustedChildIssuance=Object.freeze({
   parent_credential_id:root.root_credential_id,
   credential_id:parameters.credential_id,
   delegatee:task.agent_id as ExactTrustedChildIssuance["delegatee"],
   validity_seconds:parameters.validity_seconds,
   credential_status:structuredClone(status),
   permissions:Object.freeze(structuredClone(task.permissions))
  });
  this.#inFlight=true;
  try{
   // Reserve BEFORE native IPC. Network failure and lost ACK remain uncertain.
   await this.#journal.reserveChild({
    session_id:root.session_id,epoch:task.epoch,task_id:task.task_id,
    credential_id:request.credential_id,
    parent_credential_id:request.parent_credential_id,
    authority_digest:root.authority_digest,
    permissions_sha256:sha(task.permissions),
    status_list_credential:status.statusListCredential,
    status_list_index:status.statusListIndex
   });
   this.#attempted.add(taskId);
   // The private MCP session transports an opaque one-use reference.
   // Recheck the root inside the callback, immediately before native signing.
   const privateEffect=async()=>{
    const current=this.#coordinator.assertTrustedGatewayAuthorityBinding();
    if(current.root_credential_id!==root.root_credential_id||
       current.authority_digest!==root.authority_digest||
       current.session_id!==root.session_id||
       this.#nowMs()>=end)
     fail("Engineer root changed after Child reservation");
    return this.#port.issueChild(request);
   };
   // Both MCP paths reserve before the original native Rust call; a
   // failed stdio broker is NOT retried via the in-process implementation.
   // native-stdio causes the private MCP PROCESS to invoke the same Rust
   // socket. The trusted owner still rechecks the root immediately before
   // dispatch; it never retries an ambiguous signing request.
   const signed=this.#mcpTransport==="native-stdio"
     ?await (async()=>{
       const current=this.#coordinator.assertTrustedGatewayAuthorityBinding();
       if(current.root_credential_id!==root.root_credential_id||
          current.authority_digest!==root.authority_digest||
          current.session_id!==root.session_id||this.#nowMs()>=end)
        fail("Engineer root changed after Child reservation");
       return this.#port.issueChildViaPrivateMcp!(request);
      })()
     :await (this.#mcpTransport==="stdio"
       ?createOwnerPrivateInterprocessMcpSession("child_issue",privateEffect)
       :createOwnerPrivateChildMcpSession(privateEffect)).invokeOnce();
   // A successful Rust IPC response is NOT yet an EVM/status verification.
   if(!signed||signed.id!==request.credential_id||
      signed.credentialSubject?.sub!==task.agent_did||
      !isDeepStrictEqual(signed.credentialSubject?.per,request.permissions)||
      !isDeepStrictEqual(signed.credentialStatus,request.credential_status)||
      !withinBound(signed,Math.min(Date.parse(root.root_expires_at),
        Date.parse(root.expires_at))))
    fail("native Child credential differs from trusted Task");
   const latest=this.#coordinator.assertTrustedGatewayAuthorityBinding();
   if(latest.root_credential_id!==root.root_credential_id||
      latest.authority_digest!==root.authority_digest||
      this.#nowMs()>=end)
    fail("operational root changed during native Child issuance");
   const receipt:VerifiedStagedChild=Object.freeze({
    status:"native_child_response_verified_staged",session_id:task.session_id,
    task_id:task.task_id,epoch:task.epoch,agent_id:task.agent_id,
    agent_did:task.agent_did,root_credential_id:root.root_credential_id,
    credential_id:signed.id,authority_digest:root.authority_digest,
    permissions:Object.freeze(structuredClone(task.permissions)),
    status_list_credential:status.statusListCredential,
    status_list_index:status.statusListIndex,
    expires_at:new Date(end).toISOString(),gateway_execution_authorized:false
   });
   this.#issued.set(taskId,receipt);
   this.#signedForA2A.set(taskId,structuredClone(signed));
   return receipt;
  }catch(error){
   // Fail closed even for ambiguous journal/IPC/credential response failures.
   this.#failed=true;
   throw error;
  }finally{this.#inFlight=false;}
 }
}
