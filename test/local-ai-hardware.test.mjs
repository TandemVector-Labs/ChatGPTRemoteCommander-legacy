import test from 'node:test';
import assert from 'node:assert/strict';
import {inspectNvidiaVram,inspectAmdVram} from '../src/local-ai-hardware.mjs';

const fakeFs={lstatSync:()=>({isFile:()=>true,isSymbolicLink:()=>false})};
const fakeSpawn=(exe,args,options)=>{
  assert.equal(exe,'C:\\Windows\\System32\\nvidia-smi.exe');
  assert.deepEqual(args,['--query-gpu=name,memory.total,memory.free','--format=csv,noheader,nounits']);
  assert.equal(options.shell,false);assert.equal(options.windowsHide,true);
  assert.ok(options.timeout<=3000);
  return {status:0,stdout:'NVIDIA GeForce RTX 3080, 10240, 7924\n'};
};
test('NVIDIA path is fixed and driver counters parsed into MiB only',()=>{
  const result=inspectNvidiaVram({platform:'win32',filesystem:fakeFs,spawn:fakeSpawn});
  assert.deepEqual(result,{schema:1,gpuStatus:'OBSERVED',source:'NVIDIA_SMI',
    gpus:[{name:'NVIDIA GeForce RTX 3080',totalVramMiB:10240,freeVramMiB:7924}],
    modelFitStatus:'UNVERIFIED'});
});
test('absent native NVIDIA binary is not mistaken for absence of all GPUs',()=>{
  const result=inspectNvidiaVram({platform:'linux',filesystem:{lstatSync:()=>{throw new Error('ENOENT');}},spawn:()=>{throw new Error('must not execute');}});
  assert.equal(result.gpuStatus,'UNVERIFIED');
  assert.equal(result.reason,'NVIDIA_SMI_NOT_AVAILABLE');
});
test('malformed/free>total values are not reported as observed',()=>{
  for(const stdout of ['GPU, 1, 2\n','GPU, unknown, 30\n','GPU, 0, 0\n']){
    const result=inspectNvidiaVram({platform:'win32',filesystem:fakeFs,spawn:()=>({status:0,stdout})});
    assert.equal(result.gpuStatus,'UNVERIFIED');
    assert.equal(result.reason,'NVIDIA_SMI_OUTPUT_INVALID');
    assert.deepEqual(result.gpus,[]);
  }
});
test('missing, symlink and failed native command do not generate GPU claims',()=>{
  const sym={lstatSync:()=>({isFile:()=>true,isSymbolicLink:()=>true})};
  assert.equal(inspectNvidiaVram({platform:'win32',filesystem:sym}).gpuStatus,'UNVERIFIED');
  const err=inspectNvidiaVram({platform:'linux',filesystem:fakeFs,spawn:()=>({status:1,stdout:'error'})});
  assert.equal(err.reason,'NVIDIA_SMI_QUERY_FAILED');
});
test('unsupported GPU ecosystem does not claim no GPU',()=>{
  const result=inspectNvidiaVram({platform:'darwin',filesystem:fakeFs,spawn:()=>{throw Error('must not spawn');}});
  assert.equal(result.gpuStatus,'UNVERIFIED');
});

function amdFiles(overrides={}) {
  const nums={
    mem_info_vram_total:'536870912\n',
    mem_info_vram_used:'396288000\n',
    mem_info_gtt_total:'7762178048\n',
    mem_info_gtt_used:'306827264\n',
    ...overrides
  };
  return {
    readdirSync:()=>['card1','card1-DP-1','renderD128'],
    realpathSync:()=>'/sys/devices/pci0000:00/0000:04:00.0',
    readFileSync:p=>{
      if(p.endsWith('/vendor'))return '0x1002\n';
      const key=p.split('/').at(-1);
      if(!(key in nums)) throw Error('ENOENT');
      return nums[key];
    }
  };
}
test('AMDGPU sysfs reports real VRAM bytes separately from GTT without summing them',()=>{
  const snap=inspectAmdVram({platform:'linux',filesystem:amdFiles()});
  assert.deepEqual(snap,{schema:1,gpuStatus:'OBSERVED',source:'AMDGPU_SYSFS',
    gpus:[{card:'card1',vramTotalBytes:536870912,vramUsedBytes:396288000,
      vramFreeBytes:140582912,gttTotalBytes:7762178048,gttUsedBytes:306827264,
      gttFreeBytes:7455350784}],
    modelFitStatus:'UNVERIFIED',memoryMeaning:'VRAM_AND_GTT_SEPARATE_DRIVER_COUNTERS'});
});
test('AMDGPU missing, non-Linux and non-AMD sysfs never invent VRAM',()=>{
  assert.equal(inspectAmdVram({platform:'win32',filesystem:amdFiles()}).gpuStatus,'UNVERIFIED');
  assert.equal(inspectAmdVram({platform:'linux',filesystem:{readdirSync:()=>{throw Error('ENOENT');}}}).reason,'AMDGPU_SYSFS_NOT_AVAILABLE');
  assert.equal(inspectAmdVram({platform:'linux',filesystem:{...amdFiles(),readFileSync:()=> '0x10de'}}).reason,'AMDGPU_SYSFS_NOT_AVAILABLE');
});
test('AMDGPU malformed and inconsistent memory values fail closed',()=>{
  for(const field of ['mem_info_vram_total','mem_info_vram_used','mem_info_gtt_total','mem_info_gtt_used']){
    const snap=inspectAmdVram({platform:'linux',filesystem:amdFiles({[field]:'not-a-number'})});
    assert.equal(snap.gpuStatus,'UNVERIFIED');
    assert.equal(snap.reason,'AMDGPU_SYSFS_INVALID');
  }
  assert.equal(inspectAmdVram({platform:'linux',filesystem:amdFiles({
    mem_info_vram_used:'536870913'})}).gpuStatus,'UNVERIFIED');
  assert.equal(inspectAmdVram({platform:'linux',filesystem:amdFiles({
    mem_info_gtt_used:'7762178049'})}).gpuStatus,'UNVERIFIED');
});
test('AMDGPU sysfs root cannot be redirected by tool arguments',()=>{
  const snapshot=inspectAmdVram({platform:'linux',filesystem:amdFiles(),sysfsRoot:'/tmp/evil'});
  assert.equal(snapshot.gpuStatus,'UNVERIFIED');
});
