// Reads a short-lived local QA Keycloak discovery receipt only.
// It never requests a token and must not be interpreted as owner authorization.
import fs from 'node:fs';
import os from 'node:os';
import {readPinnedFileSync} from '../src/pinned-file-read-sync.mjs';
import path from 'node:path';
import {validateV2OAuthProvider} from '../src/v2-oauth-provider-preflight.mjs';
// LOCALAPPDATA is ambient input, not a proof of native owner identity.
const home=os.userInfo().homedir;
const expected=path.join(home,'AppData','Local','ChatGPTRemoteCommander',
  'qa','identity-provider','.rc012-temporary-realm-tls','metadata.json');
const samePath=(left,right)=>path.resolve(left).toLowerCase()===path.resolve(right).toLowerCase();
if(process.platform!=='win32'||!path.isAbsolute(home)||process.argv.length!==3
  ||!path.isAbsolute(process.argv[2])||!samePath(process.argv[2],expected))
  throw Error('RC012_LOCAL_QA_METADATA_SOURCE_REQUIRED');
// Reject redirected or aliased components before reading the bounded receipt.
let cursor=path.parse(expected).root;
for(const part of expected.slice(cursor.length).split(path.sep).filter(Boolean)){
  cursor=path.join(cursor,part);
  const entry=fs.lstatSync(cursor,{bigint:true});
  if(entry.isSymbolicLink()||(!samePath(cursor,expected)&&!entry.isDirectory()))
    throw Error('RC012_LOCAL_QA_METADATA_FILE_INVALID');
}
if(!samePath(fs.realpathSync.native(expected),expected))
  throw Error('RC012_LOCAL_QA_METADATA_FILE_INVALID');
const stat=fs.lstatSync(expected,{bigint:true});
if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1n||stat.size>65536n)
  throw Error('RC012_LOCAL_QA_METADATA_FILE_INVALID');
const metadata=JSON.parse(readPinnedFileSync(expected,65536,stat,'RC012_LOCAL_QA_METADATA_FILE_INVALID').toString('utf8'));
const issuer='https://qa-issuer.example/realms/commander-v012';
const resource='https://qa-mcp.example/mcp';
const r=validateV2OAuthProvider({issuer,resource,metadata,
  requiredScopes:['commander.workflow'],
  clientRegistration:'pre-registered',tokenType:'JWT'});
console.log(JSON.stringify({
  pinnedIssuer:r.issuer===issuer,pinnedResource:r.audience===resource,
  scopes:r.scopes,
  pkceMetadataEligible:true,
  trustedTokenIssued:false,
  ownerAuthorized:false,
  g1AuthenticatedChat:r.claimOfAuthenticatedChat
}));
