import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const SCRIPT = fileURLToPath(new URL('../tools/json-field.mjs', import.meta.url));
function fixture(t) {
  const dir=mkdtempSync(join(tmpdir(),'rc012-json-field-own-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const file=join(dir,'data.json');
  writeFileSync(file,'{"nested":{"value":7},"array":[{"ok":true}],"constructor":"own-ctor","__proto__":{"own":"yes"}}');
  return file;
}
function read(file,field) {
  const result=spawnSync(process.execPath,[SCRIPT,'--file',file,'--field',field],{encoding:'utf8',timeout:5000,windowsHide:true});
  assert.equal(result.error,undefined);
  return result;
}
test('CLI returns exact own JSON fields, including explicitly provided special names',t=>{
  const f=fixture(t);
  for(const [field,wanted] of [['nested.value','7'],['array.0.ok','true'],['constructor','own-ctor'],['__proto__.own','yes']]){
    const result=read(f,field);
    assert.equal(result.status,0,field);
    assert.equal(result.stdout.trim(),wanted,field);
  }
});
test('CLI rejects inherited properties absent from parsed JSON',t=>{
  const f=fixture(t);
  for(const field of ['nested.constructor','nested.toString','nested.__proto__','nested.hasOwnProperty','array.constructor','nested.constructor.name']){
    const result=read(f,field);
    assert.equal(result.status,3,field);
    assert.equal(result.stdout,'',field);
  }
});
test('CLI rejects missing path segments without disclosing prototype values',t=>{
  const f=fixture(t);
  const result=read(f,'nested.missing');
  assert.equal(result.status,3);
  assert.equal(result.stdout,'');
});
