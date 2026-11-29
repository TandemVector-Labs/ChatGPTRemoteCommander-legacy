import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const cli=fileURLToPath(new URL('./durable-send.mjs',import.meta.url));
function race(side){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-durable-swap-'));
 try{
   const jobs=path.join(root,'store','jobs','Linux');
   const staging=path.join(root,'store','staging','Linux');
   const allowed=path.join(root,'allowed');
   fs.mkdirSync(jobs,{recursive:true});
   fs.mkdirSync(staging,{recursive:true});
   fs.mkdirSync(allowed);
   const id='race-qa-001',source=path.join(allowed,'original.bin');
   const payload=Buffer.from('QA_PAYLOAD_NONSECRET_1234567890');
   fs.writeFileSync(source,payload);
   const part=path.join(staging,id+'.part');fs.writeFileSync(part,'');
   const outside=path.join(root,'outside.bin');
   fs.writeFileSync(outside,side==='source'?Buffer.alloc(payload.length,0x52):'');
   const st=fs.statSync(source);
   const job={schema:'ctmesh-durable-v1',id,peer:'Linux',from:'PC',
     path:source,sourceRoot:allowed,name:path.basename(source),bytes:st.size,
     mtimeMs:st.mtimeMs,ino:st.ino,dev:st.dev,copiedBytes:0,
     status:'QUEUED',createdAt:'2026-11-29T00:00:00.000Z'};
   const record=path.join(jobs,id+'.json');
   fs.writeFileSync(record,JSON.stringify(job));
   const target=side==='source'?source:part;
   const hook=path.join(root,'hook.mjs');
   fs.writeFileSync(hook,"import fs from 'node:fs';\n"
      +"const raw=fs.openSync.bind(fs);let swapped=false;\n"
      +"fs.openSync=(file,flags,mode)=>{if(!swapped&&String(file)===process.env.TVL_SWAP_FILE){\n"
      +"swapped=true;fs.unlinkSync(file);fs.symlinkSync(process.env.TVL_OUTSIDE,file);\n"
      +"}return raw(file,flags,mode);};\n");
   const p=spawnSync(process.execPath,['--import',hook,cli,'work','--peer','Linux','--id',id],{
     encoding:'utf8',timeout:15000,
     env:{...process.env,COMMANDER_TRANSFER_HOME:path.join(root,'store'),
       TVL_SWAP_FILE:target,TVL_OUTSIDE:outside}
   });
   assert.equal(p.error,undefined,String(p.error??''));
   assert.equal(p.status,0,p.stderr);
   assert.equal(JSON.parse(fs.readFileSync(record,'utf8')).status,'FAILED',
     'worker must fail closed after a path-to-descriptor swap');
   assert.equal(fs.readFileSync(outside).equals(
     side==='source'?Buffer.alloc(payload.length,0x52):Buffer.alloc(0)),true,
     'outside file must not be written');
   if(side==='source')assert.equal(fs.readFileSync(part).length,0,
     'forged source cannot be copied into staging');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
}
test('staging symlink swap at open never writes outside file',{skip:process.platform!=='linux'},()=>race('part'));
test('source symlink swap at open never copies outside bytes',{skip:process.platform!=='linux'},()=>race('source'));
