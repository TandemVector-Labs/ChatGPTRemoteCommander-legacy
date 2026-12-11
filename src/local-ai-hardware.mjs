// Optional V1-09 NVIDIA telemetry. Fixed paths, read-only query, no shell or model execution.
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';

function candidates(platform) {
  if(platform==='win32')return [
    'C:\\Windows\\System32\\nvidia-smi.exe',
    'C:\\Program Files\\NVIDIA Corporation\\NVSMI\\nvidia-smi.exe'
  ];
  if(platform==='linux')return ['/usr/bin/nvidia-smi','/usr/local/bin/nvidia-smi'];
  return [];
}

export function inspectNvidiaVram({
  platform=process.platform, filesystem=fs, spawn=spawnSync
}={}) {
  const missing={schema:1,gpuStatus:'UNVERIFIED',reason:'NVIDIA_SMI_NOT_AVAILABLE',gpus:[]};
  for (const file of candidates(platform)) {
    try {
      const stat=filesystem.lstatSync(file);
      if (!stat.isFile() || stat.isSymbolicLink()) continue;
    } catch { continue; }
    let result;
    try {
      result=spawn(file,
        ['--query-gpu=name,memory.total,memory.free','--format=csv,noheader,nounits'],
        {encoding:'utf8',timeout:3000,maxBuffer:16384,windowsHide:true,shell:false}
      );
    } catch { return {schema:1,gpuStatus:'UNVERIFIED',reason:'NVIDIA_SMI_EXEC_FAILED',gpus:[]}; }
    if (!result || result.error || result.status!==0 || typeof result.stdout!=='string') {
      return {schema:1,gpuStatus:'UNVERIFIED',reason:'NVIDIA_SMI_QUERY_FAILED',gpus:[]};
    }
    const lines=result.stdout.trim().split(/\r?\n/).filter(Boolean);
    if(lines.length<1||lines.length>16){
      return {schema:1,gpuStatus:'UNVERIFIED',reason:'NVIDIA_SMI_OUTPUT_INVALID',gpus:[]};
    }
    const gpus=[];
    for (const line of lines) {
      const cols=line.split(',').map(s=>s.trim());
      if(cols.length!==3 || cols[0].length<1 || cols[0].length>128 ||
          !/^\d+$/.test(cols[1]) || !/^\d+$/.test(cols[2])){
        return {schema:1,gpuStatus:'UNVERIFIED',reason:'NVIDIA_SMI_OUTPUT_INVALID',gpus:[]};
      }
      const totalVramMiB=Number(cols[1]),freeVramMiB=Number(cols[2]);
      if(!Number.isSafeInteger(totalVramMiB)||!Number.isSafeInteger(freeVramMiB)
        ||totalVramMiB<1||totalVramMiB>10000000||freeVramMiB>totalVramMiB){
        return {schema:1,gpuStatus:'UNVERIFIED',reason:'NVIDIA_SMI_OUTPUT_INVALID',gpus:[]};
      }
      gpus.push({name:cols[0],totalVramMiB,freeVramMiB});
    }
    // These are instant driver counters, not proof that a model can fit or execute.
    return {schema:1,gpuStatus:'OBSERVED',source:'NVIDIA_SMI',gpus,modelFitStatus:'UNVERIFIED'};
  }
  return missing;
}

/**
 * Read the Linux AMDGPU sysfs memory counters. GTT (shared system memory) is
 * not VRAM and must never be added to VRAM to claim a model can fit.
 * Reference: https://docs.kernel.org/gpu/amdgpu/driver-misc.html
 */
export function inspectAmdVram({
  platform=process.platform, filesystem=fs, sysfsRoot='/sys/class/drm'
}={}) {
  const unavailable={schema:1,gpuStatus:'UNVERIFIED',reason:'AMDGPU_SYSFS_NOT_AVAILABLE',gpus:[]};
  const invalid={schema:1,gpuStatus:'UNVERIFIED',reason:'AMDGPU_SYSFS_INVALID',gpus:[]};
  if(platform!=='linux') return unavailable;
  const base=String(sysfsRoot);
  if(base!=='/sys/class/drm') return unavailable;
  let cards;
  try {
    cards=filesystem.readdirSync(base).filter(x=>/^card\d{1,3}$/.test(x)).sort();
  } catch { return unavailable; }
  if(cards.length>16) return invalid;
  const gpus=[];
  function readCounter(file) {
    const value=filesystem.readFileSync(file,'utf8');
    if(typeof value!=='string' || value.length>32 || !/^\d+\s*$/.test(value)) throw Error('AMDGPU_BAD_COUNTER');
    const n=Number(value.trim());
    if(!Number.isSafeInteger(n) || n<0) throw Error('AMDGPU_BAD_COUNTER');
    return n;
  }
  for(const card of cards) {
    const dir='/sys/class/drm/'+card+'/device';
    let root;
    try {
      root=filesystem.realpathSync(dir);
      if(typeof root!=='string' || !root.startsWith('/sys/devices/')) return invalid;
      const vendor=filesystem.readFileSync(dir+'/vendor','utf8').trim().toLowerCase();
      if(vendor!=='0x1002') continue;
    } catch { continue; } // Unavailable PCI device or unreadable vendor is not an AMD claim.
    try {
      const vramTotalBytes=readCounter(dir+'/mem_info_vram_total');
      const vramUsedBytes=readCounter(dir+'/mem_info_vram_used');
      const gttTotalBytes=readCounter(dir+'/mem_info_gtt_total');
      const gttUsedBytes=readCounter(dir+'/mem_info_gtt_used');
      if(vramTotalBytes===0 || vramUsedBytes>vramTotalBytes
        || gttUsedBytes>gttTotalBytes) return invalid;
      gpus.push({card,vramTotalBytes,vramUsedBytes,
        vramFreeBytes:vramTotalBytes-vramUsedBytes,
        gttTotalBytes,gttUsedBytes,gttFreeBytes:gttTotalBytes-gttUsedBytes});
    } catch { return invalid; }
  }
  if(gpus.length===0) return unavailable;
  return {schema:1,gpuStatus:'OBSERVED',source:'AMDGPU_SYSFS',gpus,
    modelFitStatus:'UNVERIFIED',memoryMeaning:'VRAM_AND_GTT_SEPARATE_DRIVER_COUNTERS'};
}
