import test from 'node:test';
import assert from 'node:assert/strict';
import {PUBLICATION_REPO,nativeGhEnvironment,readNativeGhApiStatus,
  observeNativeGitHubPublication} from '../tools/universal-install/native-github-publication.mjs';
const commit='a'.repeat(40),tag='v0.12.0-dev.86';
const repo={id:1374266155,full_name:PUBLICATION_REPO,owner:{id:94546844},permissions:{push:true}};
const release={id:52,tag_name:tag,draft:false,prerelease:true,published_at:'2026-11-30T00:00:00Z'};
function http(code,body){return {status:code===200?0:1,stdout:`HTTP/2.0 ${code} ${code===200?'OK':'Not Found'}\r\ncontent-type: application/json\r\n\r\n${JSON.stringify(body)}`,stderr:''};}
function fixture(platform='linux',currentTag=tag){
 const replies=new Map([['',http(200,repo)],['releases/tags/'+currentTag,http(404,{message:'Not Found'})],
   ['git/ref/tags/'+currentTag,http(200,{ref:'refs/tags/'+currentTag,object:{type:'commit',sha:commit}})]]);
 const requests=[];
 const run=(bin,args,opts)=>{
  assert.equal(bin,'/trusted/gh');
  assert.deepEqual(args.slice(0,4),['api','--method','GET','--hostname']);
  assert.equal(args[4],'github.com');
  assert.deepEqual(Object.keys(opts.env).sort(),Object.keys(nativeGhEnvironment({platform,
    home:platform==='linux'?'/home/owner':'C:\\Users\\Owner'})).sort());
  assert.equal('GH_TOKEN' in opts.env,false);
  assert.equal('GH_REPO' in opts.env,false);
  assert.equal('HTTPS_PROXY' in opts.env,false);
  assert.equal(opts.env.GH_HOST,'github.com');
  const prefix='repos/'+PUBLICATION_REPO;
  assert.equal(args.at(-1).startsWith(prefix),true);
  const suffix=args.at(-1).slice(prefix.length).replace(/^\//,'');
  requests.push(suffix);
  if(!replies.has(suffix))throw Error('unexpected fixture route '+suffix);
  return replies.get(suffix);
 };
 const invoke=(options={})=>observeNativeGitHubPublication({tag:currentTag,sourceCommit:commit,
  platform,home:platform==='linux'?'/home/owner':'C:\\Users\\Owner',
  getBinary:()=>'/trusted/gh',trustBinary:()=>true,verifyVersion:()=>true,
  runner:run,...options});
 return {replies,requests,invoke};
}
for(const platform of ['linux','win32']){
 test(`${platform} exact privileged signed source absent release: UNPUBLISHED`,async()=>{
  const f=fixture(platform),result=await f.invoke();
  assert.equal(result.publicationState,'UNPUBLISHED');
  assert.equal(result.publicationObservationVerified,true);
  assert.equal(result.releasePublishedAndAccepted,false);
  assert.deepEqual(f.requests,['','releases/tags/'+tag]);
 });
 test(`${platform}: published prerelease NEVER becomes public stable accepted`,async()=>{
  const f=fixture(platform);
  f.replies.set('releases/tags/'+tag,http(200,release));
  const out=await f.invoke();
  assert.equal(out.publicationState,'PUBLISHED_UNACCEPTED');
  assert.equal(out.publicationObservationVerified,true);
  assert.equal(out.prerelease,true);
  assert.deepEqual(f.requests,['','releases/tags/'+tag,'git/ref/tags/'+tag]);
 });
 test(`${platform}: draft/unknown status is never proof of not published`,async()=>{
  for(const candidate of [{...release,draft:true},{...release,published_at:null},{...release,tag_name:'v0.12.1'}]){
   const f=fixture(platform);
   f.replies.set('releases/tags/'+tag,http(200,candidate));
   const out=await f.invoke();
   assert.equal(out.publicationState,'UNKNOWN');
   assert.equal(out.publicationObservationVerified,false);
  }
 });
 test(`${platform}: repository numeric identity and push privilege required for negative proof`,async()=>{
  for(const r of [{...repo,id:4},{...repo,owner:{id:4}},
    {...repo,permissions:{push:false}}, {...repo,permissions:{}}]){
   const f=fixture(platform);f.replies.set('',http(200,r));
   assert.equal((await f.invoke()).publicationState,'UNKNOWN');
   assert.deepEqual(f.requests,['']);
  }
 });
 test(`${platform}: wrong tag source or annotated tag mismatch blocks publication`,async()=>{
  const cases=[{ref:'refs/tags/'+tag,object:{type:'commit',sha:'b'.repeat(40)}},
    {ref:'refs/tags/v0.12.1',object:{type:'commit',sha:commit}},
    {ref:'refs/tags/'+tag,object:{type:'blob',sha:commit}}];
  for(const item of cases){
   const f=fixture(platform);f.replies.set('releases/tags/'+tag,http(200,release));
   f.replies.set('git/ref/tags/'+tag,http(200,item));
   assert.equal((await f.invoke()).publicationState,'UNKNOWN');
  }
 });
 test(`${platform}: only full verified annotated tag chain classifies a published release`,async()=>{
  const f=fixture(platform),tagSha='e'.repeat(40);
  f.replies.set('releases/tags/'+tag,http(200,release));
  f.replies.set('git/ref/tags/'+tag,http(200,{ref:'refs/tags/'+tag,object:{type:'tag',sha:tagSha}}));
  f.replies.set('git/tags/'+tagSha,http(200,{tag,object:{type:'commit',sha:commit}}));
  assert.equal((await f.invoke()).publicationState,'PUBLISHED_UNACCEPTED');
  assert.equal(f.requests.at(-1),'git/tags/'+tagSha);
 });
}
test('input, CLI status mismatch, fake HTTP status and dynamic route are fail-closed',async()=>{
 const f=fixture();
 await assert.rejects(f.invoke({tag:'v0.12.0;cat /etc/passwd'}),{code:'RC012_PUBLICATION_PIN_INVALID'});
 await assert.rejects(f.invoke({sourceCommit:'untrusted'}),{code:'RC012_PUBLICATION_PIN_INVALID'});
 for(const result of [http(403,{message:'Forbidden'}),{...http(200,repo),status:1},
  {status:0,stdout:'not HTTP'},{status:0,stdout:'HTTP/2.0 200 OK\n\ninvalid'}]){
  assert.throws(()=>readNativeGhApiStatus(result),{code:'RC012_PUBLICATION_GITHUB_RESPONSE_UNTRUSTED'});
 }
});
test('read-only observation never creates an owner approval or install effect',async()=>{
 const f=fixture();const s=await f.invoke();
 assert.equal(s.releasePublishedAndAccepted,false);
 assert.equal('approved' in s,false);
 assert.equal('grant' in s,false);
 assert.equal('mainMcpCutover' in s,false);
});

test('untrusted native GH arguments cannot claim publication via owner environment',()=>{
 assert.throws(()=>nativeGhEnvironment({platform:'win32',home:'/tmp/owner'}),
   {code:'RC012_PUBLICATION_OWNER_HOME_INVALID'});
 assert.throws(()=>nativeGhEnvironment({platform:'linux',home:'not-absolute'}),
   {code:'RC012_PUBLICATION_OWNER_HOME_INVALID'});
 const linux=nativeGhEnvironment({platform:'linux',home:'/home/owner'});
 assert.equal(linux.GH_CONFIG_DIR,'/home/owner/.config/gh');
 assert.equal(Object.hasOwn(linux,'GH_TOKEN'),false);
});

test('one source adapter accepts future compatible release families without host patches',async()=>{
 for(const version of ['v0.12.1','v0.13.0-dev.7','v0.13.0','v1.0.0','v2.42.6']){
  const f=fixture('linux',version),out=await f.invoke();
  assert.equal(out.publicationState,'UNPUBLISHED');
  assert.equal(out.tag,version);
  assert.deepEqual(f.requests,['','releases/tags/'+version]);
 }
 for(const version of ['v0.11.99','v0.12.0-dev.0','v0.12.0-rc.1',
   'v0.12.00','v01.0.0','v1.0.0+evil','v999999999999999999999.0.0']){
  const f=fixture();
  await assert.rejects(f.invoke({tag:version}),{code:'RC012_PUBLICATION_PIN_INVALID'},version);
  assert.deepEqual(f.requests,[]);
 }
});
