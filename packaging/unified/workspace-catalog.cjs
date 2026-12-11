'use strict';
const fs=require('node:fs');
const path=require('node:path');
const {createHash}=require('node:crypto');
const invalid=()=>{throw Error('WORKSPACE_CATALOG_INVALID');};
function projectAddons(doc,platform){
  const os=platform==='win32'?'windows':platform==='linux'?'linux':null;
  const a=doc?.controlCenterAddons;
  if(!os||doc?.schema!==1||a?.schema!==1||a.surface!=='control-center'||
     a.defaultAutoInstall!==false||a.capability!=='DISCOVERY_ONLY_UNTIL_SIGNED_ARTIFACT_AND_OWNER_GRANT'||
     !Array.isArray(a.items)||a.items.length>64)invalid();
  const ids=new Set(),items=[];
  for(const x of a.items){
    if(!x||typeof x.id!=='string'||!/^[a-z][a-z0-9-]{1,48}$/.test(x.id)||ids.has(x.id)||
       typeof x.name!=='string'||x.name.length<1||x.name.length>100||/[\x00-\x1f\x7f]/.test(x.name)||
       x.admission!=='planned'||x.downloadDefault!==false||!Array.isArray(x.platforms)||
       x.platforms.length<1||x.platforms.length>2||new Set(x.platforms).size!==x.platforms.length||
       x.platforms.some(y=>!['windows','linux'].includes(y)))invalid();
    ids.add(x.id);
    items.push({id:x.id,name:x.name,state:'PLANNED',platformSupported:x.platforms.includes(os),installable:false});
  }
  return {readOnly:true,actionAuthorization:false,items};
}
function readCatalog(root,source,platform){
  const read=(name,max)=>{
    const file=path.join(root,name);
    let fd;
    try{
      fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)|(fs.constants.O_NONBLOCK||0));
      const before=fs.fstatSync(fd),first=fs.lstatSync(file);
      const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.size===b.size
        &&a.mtimeMs===b.mtimeMs&&a.ctimeMs===b.ctimeMs&&a.nlink===b.nlink;
      if(!before.isFile()||!first.isFile()||first.isSymbolicLink()||before.nlink!==1
        ||before.size<1||before.size>max||!same(before,first))invalid();
      const bytes=Buffer.alloc(before.size);
      let offset=0;
      while(offset<bytes.length){
        const n=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);
        if(n<=0)invalid();
        offset+=n;
      }
      const after=fs.fstatSync(fd),last=fs.lstatSync(file);
      if(!after.isFile()||!last.isFile()||last.isSymbolicLink()
        ||!same(before,after)||!same(after,last))invalid();
      return bytes;
    }finally{if(fd!==undefined)fs.closeSync(fd);}
  };
  const receipt=JSON.parse(read('source.json',1024).toString('utf8'));
  const raw=read('products.json',16384);
  if(!/^[a-f0-9]{40}$/.test(source?.head??'')||!/^[a-f0-9]{40}$/.test(source?.tree??'')||
     receipt.head!==source.head||receipt.tree!==source.tree||
     receipt.sha256!==createHash('sha256').update(raw).digest('hex'))invalid();
  return projectAddons(JSON.parse(raw.toString('utf8')),platform);
}
module.exports={projectAddons,readCatalog};
