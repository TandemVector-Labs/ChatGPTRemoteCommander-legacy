import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const workflows=path.join(root,'.github','workflows');

test('every external GitHub Action in shipped workflows is pinned to immutable commit SHA',()=>{
 const mutable=[];
 let external=0;
 for(const file of fs.readdirSync(workflows).filter(name=>name.endsWith('.yml')||name.endsWith('.yaml'))){
  const text=fs.readFileSync(path.join(workflows,file),'utf8');
  for(const [index,line] of text.split(/\r?\n/).entries()){
   const match=line.match(/^\s*(?:-\s*)?uses:\s*(\S+)/);
   if(!match||match[1].startsWith('./')||match[1].startsWith('docker://'))continue;
   external++;
   if(!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._/-]+@[0-9a-f]{40}$/.test(match[1]))
    mutable.push(file+':'+(index+1)+':'+match[1]);
  }
 }
 assert.ok(external>=80,'must cover the actual external Actions matrix');
 assert.deepEqual(mutable,[],'mutable tag or unrecognized external action ref remains');
});
