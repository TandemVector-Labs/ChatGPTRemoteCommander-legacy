import test from 'node:test';
import assert from 'node:assert/strict';
import {createOwnerPrivatePairBootstrap}
  from '../src/rc012-owner-native-scoped-canary-bootstrap-linux.mjs';
test('read-only canary rejects redirected HOME before loading worker authority', {
 skip:process.platform!=='linux'
},async()=>{
 const old={HOME:process.env.HOME,RC012_OWNER_BOOTSTRAP_SCOPE:process.env.RC012_OWNER_BOOTSTRAP_SCOPE,
  RC012_OWNER_TUNNEL_PROFILE:process.env.RC012_OWNER_TUNNEL_PROFILE,
  RC012_OWNER_PRIVATE_HTTPS_PORT:process.env.RC012_OWNER_PRIVATE_HTTPS_PORT};
 try{
  process.env.HOME='/tmp/rc012-forged-home-canary';
  process.env.RC012_OWNER_BOOTSTRAP_SCOPE='OWNER_PINNED_READ_ONLY_CANARY';
  process.env.RC012_OWNER_TUNNEL_PROFILE='Emad';
  process.env.RC012_OWNER_PRIVATE_HTTPS_PORT='47832';
  const ownerWorkerRegistry={get:async()=>null,register:async()=>false,
    revoke:async()=>false,isRevoked:async()=>false};
  await assert.rejects(createOwnerPrivatePairBootstrap({
    profileId:'MMZ-test',configSha256:'0'.repeat(64),ownerWorkerRegistry
  }),{code:'RC012_CANARY_OWNER_HOME_UNTRUSTED'});
 }finally{for(const [k,v] of Object.entries(old)){
  if(v===undefined)delete process.env[k];else process.env[k]=v;
 }}
});

test('production canary requires explicit opt-in and Core-provided durable Worker store',async()=>{
 const original=process.env.RC012_OWNER_BOOTSTRAP_SCOPE;
 try{
   process.env.RC012_OWNER_BOOTSTRAP_SCOPE='OWNER_ENROLLED_NO_GRANT';
   await assert.rejects(createOwnerPrivatePairBootstrap({
     profileId:'MMZ-v012',configSha256:'0'.repeat(64),
     ownerWorkerRegistry:{get:async()=>null,register:async()=>false,
       revoke:async()=>false,isRevoked:async()=>false}
   }),{code:'RC012_CANARY_OWNER_BOOTSTRAP_REQUIRED'});
   process.env.RC012_OWNER_BOOTSTRAP_SCOPE='OWNER_PINNED_READ_ONLY_CANARY';
   await assert.rejects(createOwnerPrivatePairBootstrap({
     profileId:'MMZ-v012',configSha256:'0'.repeat(64)
   }),{code:'RC012_CANARY_OWNER_BOOTSTRAP_REQUIRED'});
   await assert.rejects(createOwnerPrivatePairBootstrap({
     profileId:'../wrong',configSha256:'0'.repeat(64),
     ownerWorkerRegistry:{get:()=>{},register:()=>{},revoke:()=>{},isRevoked:()=>{}}
   }),{code:'RC012_CANARY_OWNER_BOOTSTRAP_REQUIRED'});
 }finally{
   if(original===undefined)delete process.env.RC012_OWNER_BOOTSTRAP_SCOPE;
   else process.env.RC012_OWNER_BOOTSTRAP_SCOPE=original;
 }
});
test('canary cannot inherit legacy J01-only NO_GRANT mode as operational permission',async()=>{
 const original=process.env.RC012_OWNER_BOOTSTRAP_SCOPE;
 try{
   for(const scope of ['OWNER_ENROLLED_NO_GRANT','FULL_ACCESS','UNRESTRICTED','']){
     process.env.RC012_OWNER_BOOTSTRAP_SCOPE=scope;
     await assert.rejects(createOwnerPrivatePairBootstrap({
       profileId:'qa-profile',configSha256:'0'.repeat(64),
       ownerWorkerRegistry:{get:async()=>null,register:async()=>false,
         revoke:async()=>false,isRevoked:async()=>false}
     }),{code:'RC012_CANARY_OWNER_BOOTSTRAP_REQUIRED'});
   }
 }finally{
   if(original===undefined)delete process.env.RC012_OWNER_BOOTSTRAP_SCOPE;
   else process.env.RC012_OWNER_BOOTSTRAP_SCOPE=original;
 }
});
