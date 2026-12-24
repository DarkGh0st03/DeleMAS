/** Owner-only diagnostics of a DENIED Orchestrator Task choice. Never sent
 * to a model; grants nothing.
 *
 * After TrustedAuthorityOnlyAdkDecisionProposer has refused a choice, this
 * module names the exact failed check and keeps a redacted copy of the model
 * output, so that the denial can be reconstructed afterwards. It re-evaluates
 * the proposer's checks in the SAME order on the SAME text; the proposer's
 * own validation is untouched and remains the only authority. A divergence is
 * reported as "unexplained", never as an accepted choice. Any internal error
 * is contained: the caller always rethrows the original denial unchanged.
 *
 * Confidential data: the record keeps no key, credential, token or signature.
 * The text is redacted (API keys, PEM blocks, compact JWS/JWT, bearer tokens,
 * long hex runs) before it is stored; only the SHA-256 of the unredacted text
 * is kept, to identify it. The proposer's context never contains secrets;
 * redaction covers anything a model might nonetheless echo. */
import {createHash} from 'node:crypto';
import {giteaPermissionCovers,isProjectTestRepairGrant,isTestAgentReadGrant,readUpdateGrantShape,isProjectTestCreateGrant,
 readCreateGrantShape,isProjectTestReadCreateGrant,readsWriteSetGrantShape,isProjectTestWriteSetGrant}
 from '../../plan-contracts/src/gitea-permission-containment.mjs';

const DENIED='Authority-only model Task choice denied';
// Same definitions as the proposer.
const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const exact=(obj,fields)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&
 Object.keys(obj).length===fields.length&&fields.every(k=>Object.hasOwn(obj,k));
const pair=p=>JSON.stringify([p.operation,p.resource]);
const isFileSpecialist=role=>role!=='orchestrator'&&role!=='test';
const TASK_FIELDS=['task_id','agent_id','depends_on','permissions','instruction'];
const MAX_TEXT=16000;

/** Closed list of check codes (one per proposer check, in proposer order). */
export const CHOICE_DENIAL_CHECKS=Object.freeze([
 'model_call_failed','model_event_error','tool_call_in_decision','decision_deadline','model_call_count',
 'empty_response','response_too_long','json_parse','terminal_reason_invalid','action_shape',
 'task_fields','task_id_format','agent_unknown','instruction_invalid','depends_on_not_list',
 'depends_on_too_many','depends_on_id_format','depends_on_duplicate','permissions_not_list',
 'permissions_empty','permissions_over_limit','task_id_reused','dependency_not_completed',
 'permission_shape','permission_duplicate','operation_not_allowed_for_agent','permission_outside_root',
 'branch_task_shape','pull_request_task_shape','test_write_outside_test_sources',
 'pull_request_in_specialist_task','task_shape','unexplained']);

const REDACTIONS=[
 ['api_key',/AIza[0-9A-Za-z_-]{20,}/gu],
 ['pem',/-----BEGIN [A-Z0-9 ]{1,40}-----[\s\S]*?-----END [A-Z0-9 ]{1,40}-----/gu],
 ['jws',/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/gu],
 ['bearer',/\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/gu],
 ['hex_secret',/(?<![0-9A-Fa-f])[0-9A-Fa-f]{64,}(?![0-9A-Fa-f])/gu]
];
/** Redact confidential-looking values; returns the text and the counts. */
export function redactChoiceText(value){
 let text=String(value??'');const redactions={};
 for(const [name,pattern] of REDACTIONS)
  text=text.replace(pattern,()=>{redactions[name]=(redactions[name]??0)+1;return '[REDACTED:'+name+']';});
 return {text,redactions};
}
const short=(value,max=200)=>redactChoiceText(String(value??'').replace(/[\x00-\x1f\x7f]/gu,' ').slice(0,max)).text;
const keysOf=v=>v&&typeof v==='object'&&!Array.isArray(v)?Object.keys(v).slice(0,20).map(k=>short(k,60)):
 Array.isArray(v)?'array':typeof v;
const shown=p=>{
 const r=typeof p?.resource==='string'?p.resource:'';
 const i=r.indexOf('/files/');let path=i>=0?r.slice(i+7):r.split('/').slice(-1)[0];
 try{path=decodeURIComponent(path);}catch{}
 return short(String(p?.operation??'').slice(0,40)+' '+path);
};
const opCounts=permissions=>Array.isArray(permissions)?permissions.reduce((m,p)=>{
 const op=typeof p?.operation==='string'?short(p.operation,40):'(invalid)';m[op]=(m[op]??0)+1;return m;},{}):undefined;

/** First failed check of the proposer for the observed decision, or "unexplained". */
export function explainChoiceDenial(proposer,observed){
 const kind=proposer.decisionKind;
 if(observed.stage==='model'){
  const {model,deadline}=observed.live??{};
  return {check:'model_call_failed',detail:{model_calls:model?.calls??null,deadline_expired:!!deadline?.aborted}};
 }
 if(observed.stage==='response'){
  // A tool call is the more specific cause (the runner then reports an error event).
  if(observed.tool_call)return {check:'tool_call_in_decision'};
  if(observed.event_error)return {check:'model_event_error'};
  if(observed.failed||observed.deadline)return {check:'decision_deadline'};
  if(observed.calls!==1)return {check:'model_call_count',detail:{calls:observed.calls}};
  if(!observed.text)return {check:'empty_response'};
  if(observed.text.length>MAX_TEXT)return {check:'response_too_long',detail:{length:observed.text.length,limit:MAX_TEXT}};
  return {check:'unexplained'};
 }
 if(observed.stage!=='validation')return {check:'unexplained'};
 let raw;
 try{raw=JSON.parse(observed.value_text);}
 catch(error){return {check:'json_parse',detail:{error:short(error?.message)}};}
 if(kind==='adaptive'){
  if(exact(raw,['action','reason'])&&['ready_for_pr','blocked'].includes(raw.action)){
   if(!(typeof raw.reason==='string'&&raw.reason.trim()&&raw.reason.length<=1000&&
        !/[\x00-\x1f\x7f]/u.test(raw.reason)))
    return {check:'terminal_reason_invalid',detail:{action:raw.action,
     reason_length:typeof raw.reason==='string'?raw.reason.length:null}};
   return {check:'unexplained'};
  }
  if(!exact(raw,['action','task'])||raw.action!=='delegate')
   return {check:'action_shape',detail:{keys:keysOf(raw),
    action:typeof raw?.action==='string'?short(raw.action,40):typeof raw?.action}};
  raw=raw.task;
 }
 if(raw&&typeof raw==='object'&&!Array.isArray(raw)&&typeof raw.depends_on==='string')
  raw={...raw,depends_on:[raw.depends_on]};
 if(!exact(raw,TASK_FIELDS)){
  const keys=raw&&typeof raw==='object'&&!Array.isArray(raw)?Object.keys(raw):[];
  return {check:'task_fields',detail:{keys:keysOf(raw),
   missing:TASK_FIELDS.filter(k=>!keys.includes(k)),extra:keys.filter(k=>!TASK_FIELDS.includes(k)).slice(0,20).map(k=>short(k,60))}};
 }
 if(typeof raw.task_id!=='string'||!ID.test(raw.task_id))return {check:'task_id_format',detail:{task_id:short(raw.task_id,140)}};
 if(typeof raw.agent_id!=='string'||!Object.hasOwn(proposer.agents,raw.agent_id))
  return {check:'agent_unknown',detail:{agent_id:short(raw.agent_id,80)}};
 if(typeof raw.instruction!=='string'||!raw.instruction.trim()||
    raw.instruction.length>4000||raw.instruction.includes('\0'))
  return {check:'instruction_invalid',detail:{length:typeof raw.instruction==='string'?raw.instruction.length:null}};
 if(!Array.isArray(raw.depends_on))return {check:'depends_on_not_list'};
 if(raw.depends_on.length>proposer.previous.length)
  return {check:'depends_on_too_many',detail:{count:raw.depends_on.length,completed:proposer.previous.length}};
 if(raw.depends_on.some(x=>typeof x!=='string'||!ID.test(x)))return {check:'depends_on_id_format'};
 if(new Set(raw.depends_on).size!==raw.depends_on.length)return {check:'depends_on_duplicate'};
 if(!Array.isArray(raw.permissions))return {check:'permissions_not_list'};
 if(!raw.permissions.length)return {check:'permissions_empty'};
 if(raw.permissions.length>16)return {check:'permissions_over_limit',detail:{count:raw.permissions.length,limit:16}};
 const known=new Set(proposer.previous.map(p=>p.task_id));
 if(known.has(raw.task_id)||
    proposer.specialistNoChanges?.some(x=>x.task_id===raw.task_id)||
    proposer.unfinishedTasks?.some(x=>x.task_id===raw.task_id)||
    proposer.verifiedFailureHistory?.some(p=>p.failed_task_id===raw.task_id))
  return {check:'task_id_reused',detail:{task_id:short(raw.task_id,140)}};
 if(raw.depends_on.some(x=>!known.has(x)))
  return {check:'dependency_not_completed',detail:{depends_on:raw.depends_on.slice(0,20).map(x=>short(x,140))}};
 const seen=new Set(),selected=[];
 for(const [index,p] of raw.permissions.entries()){
  if(!exact(p,['resource','operation'])||typeof p.resource!=='string'||typeof p.operation!=='string')
   return {check:'permission_shape',detail:{index,keys:keysOf(p)}};
  if(seen.has(pair(p)))return {check:'permission_duplicate',detail:{index,permission:shown(p)}};
  if(!proposer.agents[raw.agent_id].includes(p.operation))
   return {check:'operation_not_allowed_for_agent',detail:{index,agent_id:raw.agent_id,operation:short(p.operation,60)}};
  if(!proposer.roots.some(parent=>giteaPermissionCovers(parent,p)))
   return {check:'permission_outside_root',detail:{index,permission:shown(p)}};
  seen.add(pair(p));selected.push(p);
 }
 const counts=opCounts(selected);
 if(kind==='branch'){
  if(raw.agent_id!=='orchestrator'||selected.length!==1||
     selected[0].operation!=='create_branch'||raw.depends_on.length!==0)
   return {check:'branch_task_shape',detail:{agent_id:raw.agent_id,operations:counts,depends_on:raw.depends_on.length}};
  return {check:'unexplained'};
 }
 if(kind==='pull_request'){
  if(raw.agent_id!=='orchestrator'||selected.length!==1||selected[0].operation!=='create_pull_request')
   return {check:'pull_request_task_shape',detail:{agent_id:raw.agent_id,operations:counts}};
  return {check:'unexplained'};
 }
 const profile=proposer.projectTestSourceProfile;
 const scopedRead=kind==='adaptive'&&selected.length===1&&selected[0].operation==='read_file'&&
  (isFileSpecialist(raw.agent_id)||(raw.agent_id==='test'&&isTestAgentReadGrant(selected)));
 const oneNativeEffect=selected.length===1&&
  ['update_file','create_file','run_tests'].includes(selected[0].operation)&&
  (selected[0].operation!=='run_tests'||raw.agent_id==='test')&&
  (!['update_file','create_file'].includes(selected[0].operation)||isFileSpecialist(raw.agent_id)||
   (selected[0].operation==='create_file'&&raw.agent_id==='test'&&isProjectTestCreateGrant(selected,profile)));
 const exactNativeReadCas=!!readUpdateGrantShape(selected)&&
  (isFileSpecialist(raw.agent_id)||raw.agent_id==='test')&&
  (raw.agent_id!=='test'||isProjectTestRepairGrant(selected,profile));
 const exactNativeWriteSet=proposer.batchWrites&&!!readsWriteSetGrantShape(selected)&&
  (isFileSpecialist(raw.agent_id)||(raw.agent_id==='test'&&isProjectTestWriteSetGrant(selected,profile)));
 const exactNativeReadCreate=!!readCreateGrantShape(selected)&&
  (isFileSpecialist(raw.agent_id)||(raw.agent_id==='test'&&isProjectTestReadCreateGrant(selected,profile)));
 const edited=selected.find(p=>['update_file','create_file'].includes(p.operation));
 if(raw.agent_id==='test'&&edited&&!exactNativeWriteSet&&
    !(edited.operation==='update_file'?isProjectTestRepairGrant(selected,profile):
      isProjectTestCreateGrant([edited],profile)))
  return {check:'test_write_outside_test_sources',detail:{permission:shown(edited),operations:counts}};
 if(selected.some(p=>p.operation==='create_pull_request'))return {check:'pull_request_in_specialist_task'};
 if((kind==='adaptive'&&
     !(scopedRead||oneNativeEffect||exactNativeReadCas||exactNativeReadCreate||exactNativeWriteSet))||
    (!scopedRead&&!exactNativeReadCas&&!exactNativeReadCreate&&!exactNativeWriteSet&&
     selected.filter(p=>['update_file','create_file','run_tests'].includes(p.operation)).length!==1))
  return {check:'task_shape',detail:{agent_id:raw.agent_id,operations:counts,batch_writes:!!proposer.batchWrites}};
 return {check:'unexplained'};
}

function summaryOf(valueText,kind){
 try{
  let raw=JSON.parse(valueText);let action;
  if(kind==='adaptive'&&raw&&typeof raw==='object'&&!Array.isArray(raw)){
   action=typeof raw.action==='string'?short(raw.action,40):typeof raw.action;
   if(raw.action==='delegate')raw=raw.task;else return {action};
  }
  if(!raw||typeof raw!=='object'||Array.isArray(raw))return action?{action}:{};
  return {...(action?{action}:{}),
   task_id:typeof raw.task_id==='string'?short(raw.task_id,140):typeof raw.task_id,
   agent_id:typeof raw.agent_id==='string'?short(raw.agent_id,80):typeof raw.agent_id,
   depends_on:Array.isArray(raw.depends_on)?raw.depends_on.slice(0,20).map(x=>short(x,140)):
    typeof raw.depends_on==='string'?[short(raw.depends_on,140)]:typeof raw.depends_on,
   permission_count:Array.isArray(raw.permissions)?raw.permissions.length:null,
   operations:opCounts(raw.permissions),
   instruction_length:typeof raw.instruction==='string'?raw.instruction.length:null};
 }catch{return null;}
}

/** Build the diagnostic record of a denial (pure; may throw only on a bug). */
export function buildChoiceDenialRecord(proposer,observed,error){
 const {check,detail}=explainChoiceDenial(proposer,observed);
 const record={event:'orchestrator_choice_denied',version:1,at:new Date().toISOString(),
  decision_kind:proposer.decisionKind,next_epoch:proposer.nextEpoch,
  completed_tasks:proposer.previous?.length??null,stage:observed.stage,check,
  ...(detail?{detail}:{}),message:short(error?.message,600),proposal:null};
 if(typeof observed.text==='string'&&observed.text){
  const red=redactChoiceText(observed.text.slice(0,MAX_TEXT));
  record.proposal={text_sha256:createHash('sha256').update(observed.text,'utf8').digest('hex'),
   text_length:observed.text.length,truncated:observed.text.length>MAX_TEXT,fenced:!!observed.fenced,
   redactions:red.redactions,text:red.text,
   summary:observed.stage==='validation'?summaryOf(observed.value_text,proposer.decisionKind):null};
 }
 return record;
}

/**
 * Record a denial: one structured log line and a non-enumerable property on
 * the SAME error object (read by the console for the session data). Records
 * only the proposer's own denials. Never throws and never alters the error's
 * message, type or identity.
 */
export function recordOrchestratorChoiceDenial(proposer,observed,error,{write=line=>process.stdout.write(line)}={}){
 try{
  if(!(error instanceof Error)||!String(error.message).startsWith(DENIED)||
     Object.hasOwn(error,'orchestratorChoiceDenial'))return undefined;
  const record=Object.freeze(buildChoiceDenialRecord(proposer,observed,error));
  try{write(JSON.stringify(record)+'\n');}catch{/* logging is best effort */}
  if(Object.isExtensible(error))
   Object.defineProperty(error,'orchestratorChoiceDenial',{value:record,enumerable:false});
  return record;
 }catch{return undefined;}
}

/** The denial record carried by an error or by one of its causes. */
export function choiceDenialOf(error){
 let current=error;
 for(let depth=0;current&&typeof current==='object'&&depth<8;depth++){
  if(Object.hasOwn(current,'orchestratorChoiceDenial'))return current.orchestratorChoiceDenial;
  current=current.cause;
 }
 return undefined;
}
