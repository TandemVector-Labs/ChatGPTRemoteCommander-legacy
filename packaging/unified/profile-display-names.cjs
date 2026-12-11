'use strict';
// Display-only owner account labels; no Tunnel, credential or Core mutation.
const fs=require('node:fs'),path=require('node:path');
const SCHEMA='rc012-owner-profile-labels-v1';
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const LABEL=/^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,47}$/u;
const defaults=Object.freeze({
  'default':'Emad','chatgpt-remote-commander':'Emad','Emad':'Emad','emad-mmz':'Emad',
  'MMZ':'MMZ','mmz-linux':'MMZ','mmz-emad-laptop':'MMZ',
  'saeed-emad':'Saeid','saeed-emad-laptop':'Saeid','saeid-mmz':'Saeid'
});
const fail=x=>{throw Error(x)};
function validId(x){return typeof x==='string'&&ID.test(x)&&!x.includes('..')}
function normalizeLabel(x){
  const n=typeof x==='string'?x.normalize('NFC').trim():'';
  if(!LABEL.test(n))fail('RC012_PROFILE_DISPLAY_NAME_INVALID');
  return n;
}
function directory(p){
  const s=fs.lstatSync(p);if(!s.isDirectory()||s.isSymbolicLink())
    fail('RC012_PROFILE_LABEL_DIRECTORY_UNTRUSTED');
}
function createOwnerProfileLabels({appDataDir,userDataDir}={}){
  if(![appDataDir,userDataDir].every(x=>typeof x==='string'&&path.isAbsolute(x)))
    fail('RC012_PROFILE_LABEL_ROOT_UNTRUSTED');
  const profileDir=path.join(appDataDir,'tunnel-client');
  const labelsFile=path.join(userDataDir,'profile-display-names.json');
  function profiles(){
    if(!fs.existsSync(profileDir))return [];
    directory(profileDir);
    const names=fs.readdirSync(profileDir,{withFileTypes:true})
      .filter(x=>x.isFile()&&x.name.endsWith('.yaml'))
      .map(x=>x.name.slice(0,-5)).filter(validId).sort();
    if(names.length>100)fail('RC012_PROFILE_COUNT_UNTRUSTED');
    return [...new Set(names)];
  }
  function stored(){
    let fd;
    try{
      // Pin the opened file instead of checking a path then re-opening it.
      fd=fs.openSync(labelsFile,fs.constants.O_RDONLY
        |(process.platform==='win32'?0:fs.constants.O_NOFOLLOW));
    }catch(error){
      if(error?.code==='ENOENT')return new Map();
      fail('RC012_PROFILE_LABEL_FILE_UNTRUSTED');
    }
    try{
      const st=fs.fstatSync(fd),leaf=fs.lstatSync(labelsFile);
      if(!st.isFile()||st.size>65536||st.nlink!==1
        ||!leaf.isFile()||leaf.isSymbolicLink()
        ||leaf.dev!==st.dev||leaf.ino!==st.ino)
        fail('RC012_PROFILE_LABEL_FILE_UNTRUSTED');
      let j;try{j=JSON.parse(fs.readFileSync(fd,'utf8'))}
      catch{fail('RC012_PROFILE_LABEL_JSON_INVALID')}
      if(!j||j.schema!==SCHEMA||!j.labels||Array.isArray(j.labels)
        ||typeof j.labels!=='object'||Object.keys(j).sort().join(',')!=='labels,schema')
        fail('RC012_PROFILE_LABEL_SCHEMA_INVALID');
      const result=new Map();
      for(const [id,n] of Object.entries(j.labels)){
        if(!validId(id)||normalizeLabel(n)!==n)fail('RC012_PROFILE_LABEL_SCHEMA_INVALID');
        result.set(id,n);
      }
      return result;
    }finally{fs.closeSync(fd);}
  }
  function list(){
    const labels=stored();
    return profiles().map(profileId=>({
      profileId,displayName:labels.get(profileId)??(Object.hasOwn(defaults,profileId)?defaults[profileId]:profileId),
      customized:labels.has(profileId)
    }));
  }
  function rename(id,desired){
    if(!validId(id)||!profiles().includes(id))fail('RC012_PROFILE_LABEL_NOT_ENROLLED');
    const label=normalizeLabel(desired);
    directory(userDataDir);
    const lock=labelsFile+'.lock',temp=labelsFile+'.tmp-'+process.pid;
    let fd;
    try{
      fd=fs.openSync(lock,'wx',0o600);
      const labels=stored();labels.set(id,label);
      const body=JSON.stringify({schema:SCHEMA,labels:Object.fromEntries(labels)},null,2)+'\n';
      if(Buffer.byteLength(body)>65536)fail('RC012_PROFILE_LABEL_SIZE_LIMIT');
      fs.writeFileSync(temp,body,{encoding:'utf8',mode:0o600,flag:'wx'});
      fs.renameSync(temp,labelsFile);
    }finally{
      try{if(fd!==undefined)fs.closeSync(fd)}catch{}
      try{fs.rmSync(temp,{force:true})}catch{}
      if(fd!==undefined)try{fs.rmSync(lock,{force:true})}catch{}
    }
    return list().find(x=>x.profileId===id);
  }
  return Object.freeze({list,rename});
}
module.exports={createOwnerProfileLabels};
