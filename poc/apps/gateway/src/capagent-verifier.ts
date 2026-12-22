/**
 * Gateway verifier for CapAgent sessions (delegation mechanism "capagent").
 *
 * Classification:
 *  - ORIGINAL MECHANISM: cap_verify (Alg. 3) of the authors' library, called
 *    once per request through services/capagent-node.
 *  - INTEGRATION ADAPTER: selecting the provider root C0 for the presented
 *    Root id, building the COMPLETE parameter map (encoding.mjs), mapping the
 *    result onto VerifiedDelegation, and rejecting a repeated request uid
 *    (the authors' MCP adapter does the same; their REST adapter does not).
 *  - PROTOCOL-CONFORMANCE CORRECTIONS (declared): the root node of the request
 *    must be the reference root's node (paper Alg. 3, line 2) and the leaf
 *    capability must be valid (line 5). The public artifact does not make these
 *    two checks; the integration always does, and reports them separately.
 *
 * Request granularity (ADAPTER, trusted configuration, see
 * docs/CAPAGENT_REQUEST_GRANULARITY.md): "grouped" (reference, default) accepts
 * only version-2 presentations, where one request may cover 2-128 permissions
 * of the same operation through a `rid` list of their canonical URIs
 * (adaptation delemas-resource-size-v1) and their common directory in `res`;
 * "per-permission" accepts only version-1 presentations, one request per
 * required permission. The verifier never accepts the other format (no silent
 * fallback). It rebuilds every parameter, the common directory included, from
 * the required permissions of the prepared operation.
 *
 * Deliberately NOT done (not part of CapAgent): DID resolution, holder
 * signature checks, status lists, selective disclosure. The presenter is
 * IDENTIFIED by the holder name locked in the capability, not authenticated:
 * CapAgent capabilities are bearer tokens.
 */
import {VerificationRejectedError, VerificationUnavailableError} from "./errors.ts";
import type {
  AgentRole, MultipleVerificationRequest, Permission,
  VerificationRequest, VerifiedDelegation, VerifierPort
} from "./types.ts";
import {createHash} from "node:crypto";
import {
  requestBinding, requestParamsBound, groupedRequestParams, parseRequestGranularity, MAX_GROUPED_PERMISSIONS, LIMITS
} from "../../../packages/capagent-mechanism/src/encoding.mjs";

export interface CapAgentBinding {
  verify(root:unknown,request:string,params:string,enforceConformance:boolean):
    {status:number;library_status:number;leaf_expired:boolean;root_mismatch:boolean;depth:number;
     uid?:string;request_expires_at?:number;leaf_expires_at?:number;
     deserialize_ns?:number;cap_verify_ns?:number};
  inspect(json:string,isRequest:boolean):{uid?:string;request_expires_at?:number;expires_at:number[];depth:number};
}
export interface CapAgentRootSource {
  rootFor(rootId:string):string|undefined;
  /** Same root, parsed once (binding handle); optional. */
  rootHandleFor?(rootId:string):unknown;
}
export interface CapAgentVerifierTiming {
  /** Perimeters (microseconds):
   *  parse_us       presentation JSON parsing and provider root lookup (adapter, JS)
   *  verify_us      the whole per-request loop: parameter construction, binding
   *                 calls, request inspection (adapter + mechanism)
   *  binding_us     the Node-API verify calls as seen from JS: marshalling, C
   *                 deserialization of root/request/parameters, cap_verify,
   *                 conformance checks (root node, leaf validity), result object
   *  deserialize_us C deserialization inside the binding (cap_from_json_buffer,
   *                 cap_request_from_json_buffer, cap_params_parse_text)
   *  cap_verify_us  the ORIGINAL cap_verify() alone, timed in C
   *  replay_us      uid registry (admission) or admission-record check (revalidation) */
  record(sample:Readonly<{kind:"admission"|"revalidation";permissions:number;
    parse_us:number;verify_us:number;binding_us:number;deserialize_us:number;
    cap_verify_us:number;replay_us:number;
    /** Requests presented (= native cap_verify calls) and the granularity. */
    requests:number;granularity:string}>):void;
}

const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const DID=/^did:[A-Za-z0-9._:%-]{1,250}$/u;
const now=()=>Math.floor(Date.now()/1000);
const us=(t0:bigint)=>Number(process.hrtime.bigint()-t0)/1000;

interface Presentation {
  mechanism:"capagent";version:1|2;credential_id:string;root_credential_id:string;
  depth:0|1;
  /** Request i covers the required permissions covers[i] (version 1: [[0],[1],...]). */
  requests:string[];covers:number[][];
}
/** One request JSON carries its chain hex-encoded: C0, the Root and (depth 1)
 * the Child node, each at most the value pool plus 4 KiB of headers (fixed
 * part and 255 restriction headers), plus small fixed fields. The whole
 * presentation stays bounded by the 2 MB check below (unchanged). */
const REQUEST_MAX=2*2*(LIMITS.infoValuePool+4096)+64*1024;
function parse(raw:string,granularity:"per-permission"|"grouped",required:number):Presentation{
  const v=JSON.parse(raw) as Record<string,unknown>;
  if(!v||typeof v!=="object"||Array.isArray(v)||v.mechanism!=="capagent"||
     typeof v.credential_id!=="string"||!ID.test(v.credential_id)||
     typeof v.root_credential_id!=="string"||!ID.test(v.root_credential_id)||
     (v.depth!==0&&v.depth!==1)||!Array.isArray(v.requests)||
     v.requests.length<1||v.requests.length>128)
    throw Error("malformed");
  if(granularity==="per-permission"){
    if(v.version!==1||Object.keys(v).sort().join()!=="credential_id,depth,mechanism,requests,root_credential_id,version"||
       v.requests.some(r=>typeof r!=="string"||!r||r.length>REQUEST_MAX))
      throw Error("malformed");
    return {mechanism:"capagent",version:1,credential_id:v.credential_id,root_credential_id:v.root_credential_id,
      depth:v.depth,requests:v.requests as string[],covers:(v.requests as string[]).map((_,i)=>[i])};
  }
  // grouped: every required permission covered exactly once; indices ascending
  // inside a request; a request covers 1..MAX_GROUPED_PERMISSIONS permissions.
  if(v.version!==2||v.granularity!=="grouped"||
     Object.keys(v).sort().join()!=="credential_id,depth,granularity,mechanism,requests,root_credential_id,version")
    throw Error("malformed");
  const seen=new Set<number>(),requests:string[]=[],covers:number[][]=[];
  for(const e of v.requests as unknown[]){
    const r=e as Record<string,unknown>;
    if(!r||typeof r!=="object"||Array.isArray(r)||Object.keys(r).sort().join()!=="covers,request"||
       typeof r.request!=="string"||!r.request||r.request.length>REQUEST_MAX||
       !Array.isArray(r.covers)||r.covers.length<1||r.covers.length>MAX_GROUPED_PERMISSIONS)
      throw Error("malformed");
    const c=r.covers as unknown[];
    for(let i=0;i<c.length;i++){
      const x=c[i];
      if(!Number.isSafeInteger(x)||(x as number)<0||(x as number)>=required||seen.has(x as number)||
         (i>0&&(x as number)<=(c[i-1] as number)))
        throw Error("malformed");
      seen.add(x as number);
    }
    requests.push(r.request);covers.push(c as number[]);
  }
  if(seen.size!==required)throw Error("malformed");
  return {mechanism:"capagent",version:2,credential_id:v.credential_id,root_credential_id:v.root_credential_id,
    depth:v.depth,requests,covers};
}

export class CapAgentVerifier implements VerifierPort {
  readonly #binding:CapAgentBinding;
  readonly #roots:CapAgentRootSource;
  readonly #identities:Readonly<Record<string,string>>;
  readonly #seen=new Map<string,number>(); // uid -> retention (s)
  /** Admitted presentations that the SAME Gateway may revalidate once before an
   * effect (Phase W). Keyed by the SHA-256 of the presentation; owner memory. */
  readonly #admitted=new Map<string,{context:string;uids:string[];expires:number;revalidated:boolean}>();
  readonly #timing?:CapAgentVerifierTiming;
  readonly #granularity:"per-permission"|"grouped";

  constructor(binding:CapAgentBinding,roots:CapAgentRootSource,
    identities:Readonly<Record<string,string>>,
    options?:Readonly<{timing?:CapAgentVerifierTiming;requestGranularity?:string}>){
    if(!binding||typeof binding.verify!=="function"||typeof binding.inspect!=="function"||
       !roots||typeof roots.rootFor!=="function")
      throw Error("CapAgent verifier requires the binding and the provider roots");
    for(const role of ["engineer","orchestrator"])
      if(!DID.test(identities?.[role]??""))throw Error("CapAgent verifier identity missing: "+role);
    const values=Object.values(identities);
    if(values.some(v=>!DID.test(v))||new Set(values).size!==values.length)
      throw Error("CapAgent identities must be distinct identifiers");
    this.#binding=binding;this.#roots=roots;
    this.#identities=Object.freeze({...identities});
    this.#timing=options?.timing;
    this.#granularity=parseRequestGranularity(options?.requestGranularity) as "per-permission"|"grouped";
  }

  get requestGranularity():string{return this.#granularity;}

  /** Directory (prefix) coverage is a native CapAgent restriction mode here. */
  get allowsGiteaScopeCoverage():boolean{return true;}

  /** Admission: full verification plus request-uid replay rejection. */
  async verify(request:VerificationRequest):Promise<VerifiedDelegation>{
    return this.#admit(request.presenter,request.audience,request.challenge,
      [request.required_permission],request.signed_vp);
  }
  async verifyMultiple(request:MultipleVerificationRequest):Promise<VerifiedDelegation>{
    return this.#admit(request.presenter,request.audience,request.challenge,
      request.required_permissions,request.signed_vp);
  }

  /**
   * Internal revalidation (Gateway only, Phase W strict mode): the SAME
   * presentation, already admitted by THIS verifier for the SAME presenter,
   * audience, challenge and required permissions, is verified again in full
   * (fresh cap_verify against the provider root as it is NOW, leaf and request
   * validity, depth, locked ids) before the effect. It is not a new external
   * request: it does not consume request uids again, it is allowed once per
   * admission, never for a presentation that was not admitted, and never after
   * the requests expire. Agents cannot reach it (no HTTP route; the
   * presentation is held in Gateway owner memory).
   */
  async revalidateAdmittedMultiple(request:MultipleVerificationRequest):Promise<VerifiedDelegation>{
    const t0=process.hrtime.bigint();
    const key=sha(request?.signed_vp??"");
    const entry=this.#admitted.get(key);
    const context=contextDigest(request.presenter,request.audience,request.challenge,request.required_permissions);
    if(!entry||entry.revalidated||entry.context!==context||entry.expires<=now())
      throw new VerificationRejectedError("CapAgent revalidation denied: not an admitted presentation of this context");
    entry.revalidated=true; // before the first await: single use even with concurrency
    const r=await this.#check(request.presenter,request.audience,request.challenge,
      request.required_permissions,request.signed_vp);
    if(r.uids.length!==entry.uids.length||r.uids.some((u,i)=>u!==entry.uids[i]))
      throw new VerificationRejectedError("CapAgent revalidation denied: different requests");
    this.#timing?.record({kind:"revalidation",permissions:request.required_permissions.length,
      requests:r.uids.length,granularity:this.#granularity,parse_us:r.parse_us,verify_us:r.verify_us,binding_us:r.binding_us,deserialize_us:r.deserialize_us,cap_verify_us:r.cap_verify_us,replay_us:us(t0)-r.parse_us-r.verify_us});
    return r.verified;
  }

  async #admit(role:AgentRole,audience:string,challenge:string,
    required:readonly Permission[],signedVp:string):Promise<VerifiedDelegation>{
    const r=await this.#check(role,audience,challenge,required,signedVp);
    const t2=process.hrtime.bigint();
    // Replay protection on the request uid (as the authors' MCP adapter).
    const t=now();
    for(const [uid,exp] of this.#seen)if(exp<t)this.#seen.delete(uid);
    for(const [k,a] of this.#admitted)if(a.expires<=t)this.#admitted.delete(k);
    if(new Set(r.uids).size!==r.uids.length||r.uids.some(u=>this.#seen.has(u)))
      throw new VerificationRejectedError("CapAgent request replayed");
    for(const u of r.uids)this.#seen.set(u,Math.max(t,r.requestExpiry)+16);
    this.#admitted.set(sha(signedVp),{context:contextDigest(role,audience,challenge,required),
      uids:r.uids,expires:r.requestExpiry,revalidated:false});
    this.#timing?.record({kind:"admission",permissions:required.length,
      requests:r.uids.length,granularity:this.#granularity,parse_us:r.parse_us,verify_us:r.verify_us,binding_us:r.binding_us,deserialize_us:r.deserialize_us,cap_verify_us:r.cap_verify_us,replay_us:us(t2)});
    return r.verified;
  }

  /** Context checks and cryptographic verification, without any state change. */
  async #check(role:AgentRole,audience:string,challenge:string,
    required:readonly Permission[],signedVp:string)
    :Promise<{verified:VerifiedDelegation;uids:string[];requestExpiry:number;parse_us:number;verify_us:number;
      binding_us:number;deserialize_us:number;cap_verify_us:number}>{
    const presenter=Object.hasOwn(this.#identities,role)&&role!=="engineer"
      ?this.#identities[role]:undefined;
    if(!presenter||typeof audience!=="string"||!audience.trim()||
       typeof challenge!=="string"||!challenge.trim()||
       !Array.isArray(required)||required.length<1||required.length>128||
       typeof signedVp!=="string"||signedVp.length>2_000_000||
       new Set(required.map(p=>JSON.stringify([p?.resource,p?.operation]))).size!==required.length)
      throw new VerificationRejectedError("Invalid CapAgent authorization context");
    const t0=process.hrtime.bigint();
    let p:Presentation;
    try{p=parse(signedVp,this.#granularity,required.length);}
    catch{throw new VerificationRejectedError("Malformed CapAgent presentation");}
    if(p.version===1&&p.requests.length!==required.length)
      throw new VerificationRejectedError("CapAgent presentation does not match the required permissions");
    // Parsed once per root (binding handle) when the provider offers it.
    const root=this.#roots.rootHandleFor?this.#roots.rootHandleFor(p.root_credential_id):this.#roots.rootFor(p.root_credential_id);
    if(root===undefined||root===null)throw new VerificationRejectedError("CapAgent root unknown or withdrawn");
    const orchestrator=this.#identities.orchestrator!;
    if(p.depth===0&&(role!=="orchestrator"||p.credential_id!==p.root_credential_id))
      throw new VerificationRejectedError("CapAgent Root presented by a non-Orchestrator role");
    const ids=p.depth===0
      ?{rootId:p.root_credential_id,rootHolder:presenter}
      :{rootId:p.root_credential_id,rootHolder:orchestrator,childId:p.credential_id,childHolder:presenter};
    const parse_us=us(t0);
    const t1=process.hrtime.bigint();
    let leafExpiry=Infinity,requestExpiry=Infinity,binding_us=0,deserialize_us=0,cap_verify_us=0;
    const uids:string[]=[];
    try{
      // Audience and challenge digests: once per verification, bound in every request.
      const bound=requestBinding(audience,challenge);
      for(let i=0;i<p.requests.length;i++){
        const covered=p.covers[i]!.map(j=>required[j]!);
        // The parameters are rebuilt here from the permissions of the prepared
        // operation, never read from the presentation. A grouped request has one
        // operation, the exact resource URIs in order (rid) and their common
        // directory (res), which this verifier computes itself.
        const params=covered.length===1?requestParamsBound(covered[0]!,ids,bound):groupedRequestParams(covered,ids,bound);
        const tl=process.hrtime.bigint();
        const v=this.#binding.verify(root,p.requests[i]!,params,true);
        binding_us+=us(tl);
        deserialize_us+=(v.deserialize_ns??0)/1000;
        cap_verify_us+=(v.cap_verify_ns??0)/1000;
        // root_mismatch: Alg. 3, line 2 (binding conformance check); an answer
        // without it is a rejection.
        if(v.status!==0||v.root_mismatch!==false||v.depth!==2+p.depth){
          // Diagnostic only (status codes, no capability material).
          if(process.env.DELEMAS_CAPAGENT_DEBUG==="1")
            console.error(JSON.stringify({capagent_reject:{index:i,status:v.status,
              library_status:v.library_status,leaf_expired:v.leaf_expired,root_mismatch:v.root_mismatch,depth:v.depth,
              claimed_depth:p.depth,role,operation:covered[0]!.operation,covered:covered.length}}));
          throw new VerificationRejectedError("CapAgent rejected the request");
        }
        // The binding reports the public fields of the request it already parsed;
        // an older binding without them is asked separately.
        const info=typeof v.uid==="string"
          ?{uid:v.uid,request_expires_at:v.request_expires_at,expires_at:[v.leaf_expires_at]}
          :this.#binding.inspect(p.requests[i]!,true);
        if(typeof info.uid!=="string"||!Number.isSafeInteger(info.request_expires_at)||
           !Number.isSafeInteger(info.expires_at?.[0]))
          throw new VerificationRejectedError("CapAgent request malformed");
        uids.push(info.uid);
        leafExpiry=Math.min(leafExpiry,info.expires_at[0]!);
        requestExpiry=Math.min(requestExpiry,info.request_expires_at!);
      }
    }catch(error){
      if(error instanceof VerificationRejectedError)throw error;
      if(process.env.DELEMAS_CAPAGENT_DEBUG==="1")
        console.error(JSON.stringify({capagent_error:String((error as Error)?.message??error).slice(0,200)}));
      throw new VerificationRejectedError("CapAgent rejected the request");
    }
    const verify_us=us(t1);
    if(!Number.isFinite(leafExpiry)||!Number.isFinite(requestExpiry))
      throw new VerificationUnavailableError("CapAgent verification result incomplete");
    return {uids,requestExpiry,parse_us,verify_us,binding_us,deserialize_us,cap_verify_us,verified:{
      presenter_id:presenter,
      credential_id:p.credential_id,
      issuer_id:p.depth===0?this.#identities.engineer!:orchestrator,
      root_credential_id:p.root_credential_id,
      permissions:required.map(x=>({resource:x.resource,operation:x.operation})),
      hierarchy_depth:p.depth,
      expiration:leafExpiry===0?"never":new Date(leafExpiry*1000).toISOString()
    }};
  }
}

const sha=(s:string)=>createHash("sha256").update(s).digest("hex");
function contextDigest(role:string,audience:string,challenge:string,required:readonly Permission[]):string{
  return sha(JSON.stringify([role,audience,challenge,(required??[]).map(p=>[p?.resource,p?.operation])]));
}
