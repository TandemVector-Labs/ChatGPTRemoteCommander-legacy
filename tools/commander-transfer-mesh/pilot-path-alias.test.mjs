import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const cli=fileURLToPath(new URL('./pilot-cli.mjs',import.meta.url));
const installed=root=>{const file=path.join(root,'transfer.mjs');fs.copyFileSync(cli,file);return file;};
const cases=[
  ['pairs'],['pairs','Linux'],['pairs','Linux','transfers'],
  ['staging'],['staging','Linux']
];

for(const components of cases){
 test('pilot send rejects existing internal symlink at '+components.join('/'),
  {skip:process.platform==='win32'},()=>{
   const base=fs.mkdtempSync(path.join(os.tmpdir(),'ctmesh-pilot-alias-'));
   const home=path.join(base,'home'),outside=path.join(base,'outside');
   try{
    fs.mkdirSync(home,{mode:0o700});fs.mkdirSync(outside);
    fs.writeFileSync(path.join(home,'node.json'),JSON.stringify({alias:'PC'}));
    const source=path.join(base,'safe.bin');
    fs.writeFileSync(source,'owner-owned test bytes');
    const alias=path.join(home,...components);
    fs.mkdirSync(path.dirname(alias),{recursive:true});
    fs.symlinkSync(outside,alias,'dir');
    const r=spawnSync(process.execPath,[installed(home),'send','--peer','Linux','--path',source,'--id','alias-escape-001'],{
      encoding:'utf8',timeout:7000,env:{...process.env,COMMANDER_TRANSFER_HOME:home}
    });
    assert.notEqual(r.status,0,'CLI accepted an internal symlink alias');
    assert.match(r.stderr,/TRANSFER_DIRECTORY_UNSAFE/);
    assert.deepEqual(fs.readdirSync(outside),[],'outside-root bytes were modified');
   }finally{
    fs.rmSync(base,{recursive:true,force:true,maxRetries:10,retryDelay:100});
   }
 });
}

test('Linux transfer root requires owner-private directory permissions before reading a device record',{
 skip:process.platform!=='linux'
},()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'ctmesh-root-mode-'));
 try{
  const record=path.join(root,'node.json');
  fs.writeFileSync(record,JSON.stringify({alias:'PC'}));
  fs.chmodSync(root,0o777);
  const result=spawnSync(process.execPath,[installed(root),'info'],{
   encoding:'utf8',timeout:7000,
   env:{...process.env,COMMANDER_TRANSFER_HOME:root}
  });
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/TRANSFER_ROOT_NOT_OWNER_PRIVATE/);
  assert.deepEqual(fs.readdirSync(root).sort(),['node.json','transfer.mjs']);
 }finally{fs.chmodSync(root,0o700);fs.rmSync(root,{recursive:true,force:true});}
});
test('pilot send rejects an aliased transfer root before writing outside the configured pathname',
 ()=>{
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'ctmesh-root-alias-'));
  try{
   const actual=path.join(base,'actual'),alias=path.join(base,'alias');
   fs.mkdirSync(actual,{mode:0o700});
   fs.writeFileSync(path.join(actual,'node.json'),JSON.stringify({alias:'PC'}));
   fs.symlinkSync(actual,alias,process.platform==='win32'?'junction':'dir');
   const source=path.join(base,'sample.bin');
   fs.writeFileSync(source,'owner-owned test bytes');
   const result=spawnSync(process.execPath,[installed(actual),'send','--peer','Linux','--path',source,'--id','root-alias-001'],{
    encoding:'utf8',timeout:7000,env:{...process.env,COMMANDER_TRANSFER_HOME:alias}
   });
   assert.notEqual(result.status,0,'root alias bypassed internal path checks');
   assert.match(result.stderr,/TRANSFER_ROOT_MISMATCH|TRANSFER_ROOT_ALIAS_DENIED/);
   assert.deepEqual(fs.readdirSync(actual).sort(),['node.json','transfer.mjs'],'alias target must remain unchanged');
  }finally{fs.rmSync(base,{recursive:true,force:true,maxRetries:10,retryDelay:100});}
});
