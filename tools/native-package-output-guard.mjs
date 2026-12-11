import fs from 'node:fs';
import path from 'node:path';
import { hashBoundNativeCandidate } from './universal-install/signed-native-provenance.mjs';
import { pathToFileURL } from 'node:url';

function fail(code){throw Object.assign(new Error(code),{code});}

function inspectNativePackageOutput(root,requested){
  let realRoot;
  try{realRoot=fs.realpathSync.native(root);}catch{fail('NATIVE_PACKAGE_ROOT_INVALID');}
  const expected=path.join(realRoot,'dist','installer','Remote-Commander-Linux-amd64.deb');
  // Validate caller request as a candidate only; the fixed canonical output
  // is the exclusive filesystem path used below.
  const requestedOutput=path.resolve(realRoot,requested??path.relative(realRoot,expected));
  if(requestedOutput!==expected)fail('NATIVE_PACKAGE_OUTPUT_OUTSIDE_ROOT');
  const output=expected;
  let current=realRoot;
  for(const part of ['dist','installer']){
    current=path.join(current,part);
    try{
      const stat=fs.lstatSync(current);
      if(stat.isSymbolicLink()||!stat.isDirectory()||fs.realpathSync(current)!==current)
        fail('NATIVE_PACKAGE_OUTPUT_PARENT_UNSAFE');
    }catch(error){
      if(error?.code==='ENOENT')break;
      if(error?.code==='NATIVE_PACKAGE_OUTPUT_PARENT_UNSAFE')throw error;
      fail('NATIVE_PACKAGE_OUTPUT_PARENT_UNSAFE');
    }
  }
  let exists=false;
  try{
    const stat=fs.lstatSync(output);
    if(stat.isSymbolicLink()||!stat.isFile()||stat.nlink!==1)
      fail('NATIVE_PACKAGE_OUTPUT_TARGET_UNSAFE');
    exists=true;
  }catch(error){
    if(error?.code!=='ENOENT'){
      if(error?.code?.startsWith?.('NATIVE_PACKAGE_'))throw error;
      fail('NATIVE_PACKAGE_OUTPUT_TARGET_UNSAFE');
    }
  }
  return Object.freeze({output,exists});
}

export function resolveNativePackageOutput(root,requested){
  const {output,exists}=inspectNativePackageOutput(root,requested);
  if(exists)fail('NATIVE_PACKAGE_OUTPUT_ALREADY_EXISTS');
  return output;
}

export function verifyNativePackageOutput(root,requested,expectedSha256){
  const {output,exists}=inspectNativePackageOutput(root,requested);
  if(!exists)fail('NATIVE_PACKAGE_OUTPUT_TARGET_UNSAFE');
  if(typeof expectedSha256!=='string'||!/^[a-f0-9]{64}$/.test(expectedSha256))
    fail('NATIVE_PACKAGE_EXPECTED_SHA256_INVALID');
  // Reuse the repository's already-qualified, bounded native package hash.
  // Its nonblocking/no-follow FD and pre/post inode snapshots prevent a
  // checked regular artifact being swapped to a blocking FIFO or symlink.
  // The SHA validates bytes, not independent publisher provenance.
  let candidate;
  try{candidate=hashBoundNativeCandidate(output);}
  catch{fail('NATIVE_PACKAGE_OUTPUT_TARGET_UNSAFE');}
  // Recheck the canonical package parent and output after reading bytes.
  const after=inspectNativePackageOutput(root,requested);
  if(!after.exists||after.output!==output)
    fail('NATIVE_PACKAGE_OUTPUT_TARGET_UNSAFE');
  if(candidate.sha256!==expectedSha256)fail('NATIVE_PACKAGE_OUTPUT_SHA256_MISMATCH');
  return candidate.sha256;
}

if(import.meta.url===pathToFileURL(path.resolve(process.argv[1]??'')).href){
  const [root,requested]=process.argv.slice(2);
  if(process.argv.length!==4||!root||!requested)
    fail('NATIVE_PACKAGE_OUTPUT_GUARD_ARGUMENTS');
  console.log(resolveNativePackageOutput(root,requested));
}
