/**
 * Owner-side description of a specialist Task that ended before any of its
 * signed writes was staged (Tasks with a signed creation or a write set).
 *
 * It carries only facts the trusted side established by itself: the signed
 * grant of the Task, the reads the Gateway attested, and the revision they
 * were made at. Why the specialist stopped is NOT known here and is never
 * inferred: no text of the model is used. A granted read that was not
 * attested is not reported as read.
 */
import {exactFilePath,readUpdateGrantShape} from '../../plan-contracts/src/gitea-permission-containment.mjs';

const FIELDS=['task_id','agent_id','granted_reads','attested_reads','missing_writes','read_revision','read_evidence_sha256'];
const WRITES=['update_file','create_file'];
const ID=/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u;
const deny=s=>{throw Error('Unfinished Task: '+s);};
const path=p=>typeof p==='string'&&!!p&&p.length<=512&&!p.startsWith('/')&&
 !p.split('/').some(x=>!x||x==='.'||x==='..');
const pathList=(a,min)=>Array.isArray(a)&&a.length>=min&&a.length<=16&&
 a.every(path)&&new Set(a).size===a.length;

/** `fence` is the Gateway's own record of the irreversible pre-write fence. */
export function unfinishedTaskObservation({taskId,agentId,permissions,fence}){
 if(!Array.isArray(permissions)||readUpdateGrantShape(permissions)||
    fence?.status!=='sequential_task_fenced_before_write'||fence.task_id!==taskId||
    fence.gateway_task_completed!==false||fence.recovery_authorized!==false)
  deny('only a fenced Task with a signed creation or write set');
 if(permissions.some(p=>p.operation!=='read_file'&&!WRITES.includes(p.operation)))
  deny('unexpected signed operation');
 const files=ops=>permissions.filter(p=>ops.includes(p.operation)).map(p=>exactFilePath(p.resource));
 const granted=files(['read_file']),attested=fence.attested_read_paths;
 if(!pathList(attested,1)||!attested.every(p=>granted.includes(p)))
  deny('attested reads are not signed reads of this Task');
 const observation={task_id:taskId,agent_id:agentId,granted_reads:granted,
  attested_reads:granted.filter(p=>attested.includes(p)),missing_writes:files(WRITES),
  read_revision:fence.read_revision,read_evidence_sha256:fence.read_evidence_sha256};
 if(!isUnfinishedTaskObservation(observation))deny('invalid observation');
 for(const k of ['granted_reads','attested_reads','missing_writes'])Object.freeze(observation[k]);
 return Object.freeze(observation);
}

export function isUnfinishedTaskObservation(u){
 return !!u&&typeof u==='object'&&!Array.isArray(u)&&
  Object.keys(u).length===FIELDS.length&&FIELDS.every(k=>Object.hasOwn(u,k))&&
  typeof u.task_id==='string'&&ID.test(u.task_id)&&
  typeof u.agent_id==='string'&&!!u.agent_id&&u.agent_id!=='orchestrator'&&
  pathList(u.granted_reads,1)&&pathList(u.attested_reads,1)&&pathList(u.missing_writes,1)&&
  u.attested_reads.every(p=>u.granted_reads.includes(p))&&
  /^[a-f0-9]{40}$/u.test(u.read_revision)&&/^[a-f0-9]{64}$/u.test(u.read_evidence_sha256);
}

/** The observation describes exactly this decided Task, at this revision. */
export function describesTask(u,task,revision){
 if(!isUnfinishedTaskObservation(u)||readUpdateGrantShape(task.permissions))return false;
 const files=ops=>JSON.stringify(task.permissions.filter(p=>ops.includes(p.operation))
  .map(p=>exactFilePath(p.resource)).sort());
 return u.task_id===task.task_id&&u.agent_id===task.agent_id&&u.read_revision===revision&&
  JSON.stringify([...u.granted_reads].sort())===files(['read_file'])&&
  JSON.stringify([...u.missing_writes].sort())===files(WRITES);
}
