import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

// This directly executable QA fixture must reject unbounded argv values
// before allocating large buffers, scheduling children or changing files.
function boundedFixtureInteger(value,fallback,maximum){
  const numeric=Number(value??fallback);
  if(!Number.isSafeInteger(numeric)||numeric<0||numeric>maximum){
    process.stderr.write('QA_FIXTURE_INTEGER_OUT_OF_RANGE\n');
    process.exit(2);
  }
  return numeric;
}
// Non-detached fixture timers share one runtime budget. Reject invalid
// input independently before effects; clamp again at the actual timer call.
async function waitForFixtureDelay(delayMs){
  if(!Number.isSafeInteger(delayMs)||delayMs<0||delayMs>120000)
    throw new RangeError('QA_FIXTURE_INTEGER_OUT_OF_RANGE');
  await sleep(Math.min(120000, Math.max(0, delayMs)));
}
// Reuse the native-cwd fixture boundary of the other cross-process QA
// workers. The absolute CLI path only asserts a fixed fixture identity.
// This helper is test-only; never use it as an authorization boundary for
// a hostile same-OS-account process or a production file operation.
const effectNames=Object.freeze(['effect.txt','owner-change-effect.txt',
  'replay-epoch-effect.txt','invalid-admission-effect.txt','must-not-execute.txt',
  'fallback.txt','task.txt','follow.txt','cancel.txt']);
const deny=()=>{throw Error('QA_FIXTURE_PRIVATE_PATH_REQUIRED');};
function ordinaryDirectory(dir,privateRoot){
  const st=fs.lstatSync(dir);
  if(!st.isDirectory()||st.isSymbolicLink()||fs.realpathSync.native(dir)!==dir||
    (process.platform!=='win32'&&(st.uid!==process.getuid()||
      (st.mode&(privateRoot?0o077:0o022))!==0)))deny();
}
function fixtureTarget(requested,names){
  const cwd=fs.realpathSync.native(process.cwd());
  const temp=fs.realpathSync.native(os.tmpdir());
  const parent=path.dirname(cwd);
  if(path.relative(temp,parent)===''&&
    /^(?:rc-async|v106-signed-operation|rc-fixture-invalid-effect)-[A-Za-z0-9]{6}$/.test(path.basename(cwd))){
    ordinaryDirectory(cwd,true);
  }else if(path.basename(cwd)==='data'&&path.relative(temp,path.dirname(parent))===''&&
    /^(?:rc-async-http|rc-mcp-tasks|rc-conversation-http)-[A-Za-z0-9]{6}$/.test(path.basename(parent))){
    ordinaryDirectory(parent,true);ordinaryDirectory(cwd,false);
  }else deny();
  if(typeof requested!=='string'||!path.isAbsolute(requested))deny();
  // Windows can pass the parent's DOS 8.3 path (RUNNER~1) while native cwd
  // resolves to its long name. Resolve only the directory for comparison;
  // never use the caller's path to open a file or choose an effect root.
  const requestedParent=fs.realpathSync.native(path.dirname(requested));
  if(path.relative(cwd,requestedParent)!=='')deny();
  const known=names.find(name=>path.basename(requested)===name);
  if(!known)deny();
  return path.join(cwd,known);
}
function fixtureFileSnapshot(file){
  const st=fs.lstatSync(file,{throwIfNoEntry:false});
  if(st&&(!st.isFile()||st.isSymbolicLink()||st.nlink!==1||
    (process.platform!=='win32'&&(st.uid!==process.getuid()||(st.mode&0o022)!==0))))deny();
  return st;
}
function writeFixture(file,bytes,append){
  const before=fixtureFileSnapshot(file);
  const fd=fs.openSync(file,fs.constants.O_WRONLY|
    (append?fs.constants.O_APPEND:0)|(!before?fs.constants.O_CREAT|fs.constants.O_EXCL:0)|
    (fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0),0o600);
  try{
    const st=fs.fstatSync(fd),linked=fixtureFileSnapshot(file);
    if(!st.isFile()||st.nlink!==1||!linked||st.dev!==linked.dev||st.ino!==linked.ino||
      (before&&(st.dev!==before.dev||st.ino!==before.ino)))deny();
    if(!append)fs.ftruncateSync(fd,0);
    fs.writeFileSync(fd,bytes,'utf8');
  }finally{fs.closeSync(fd);}
}

const [rawMode, arg1, arg2, arg3] = process.argv.slice(2);
// Only exact, code-owned names may select a fixture side-effect scenario.
// The native cwd/owner-file checks remain mandatory for effects and markers.
const FIXTURE_MODES=Object.freeze({
  'sleep':'sleep','linger-stdio':'linger-stdio',
  'large':'large','effect':'effect','write':'write'
});
const mode=Object.hasOwn(FIXTURE_MODES,rawMode)?FIXTURE_MODES[rawMode]:null;
if (mode === 'sleep') {
  // A single fixed maximum is enforced before scheduling any timer.
  const delay=boundedFixtureInteger(arg1,100,120000);
  await waitForFixtureDelay(delay);
  process.stdout.write(arg2 || 'done');
} else if (mode === 'linger-stdio') {
  const holdMs = boundedFixtureInteger(arg3,10000,120000);
  const ready=arg2?fixtureTarget(arg2,['linger-stdio.ready']):null;
  if(ready&&fixtureFileSnapshot(ready))deny();
  const child = spawn(process.execPath, ['-e', `setTimeout(()=>{},${holdMs})`], {
    detached: true,
    windowsHide: true,
    cwd: os.tmpdir(),
    stdio: ['ignore', 'inherit', 'inherit']
  });
  child.unref();
  // Signal that the direct child has actually been scheduled and established
  // the inherited-stdio condition. The regression timer starts from this
  // marker, not from operation creation under unrelated CI scheduler load.
  if (ready) {
    const readyTmp = ready + '.tmp-' + process.pid;
    fs.writeFileSync(readyTmp, String(child.pid) + '\n', {encoding:'utf8',flag:'wx',mode:0o600});
    fs.renameSync(readyTmp, ready);
  }
  // Write the direct child's tiny marker synchronously, then exit immediately.
  // This constructs the intended regression condition without depending on a
  // stream callback that can be delayed under hosted-runner load while the
  // detached grandchild keeps the inherited pipe descriptor open.
  fs.writeSync(1, arg1 || 'parent-done');
  process.exit(0);
} else if (mode === 'large') {
  // Reject oversized output before allocating a buffer.
  const bytes=boundedFixtureInteger(arg1,1024,1048576);
  if(bytes > 1048576) throw new RangeError('QA_FIXTURE_INTEGER_OUT_OF_RANGE');
  process.stdout.write('x'.repeat(bytes));
} else if (mode === 'effect') {
  // Authorization of the effect path is independent of the bounded delay.
  const delay=boundedFixtureInteger(arg2,100,120000);
  writeFixture(fixtureTarget(arg1,effectNames),'x',true);
  await waitForFixtureDelay(delay);
  process.stdout.write('effect-done');
} else if (mode === 'write') {
  writeFixture(fixtureTarget(arg1,effectNames),arg2||'ok',false);
} else {
  process.stderr.write('unknown mode');
  process.exitCode = 2;
}
