import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {ensureWindowsMonitorDirectories} from '../../src/browser-companion-windows-private.mjs';

const allowedPrefixes=new Set(['rc-electron-runtime-','rc-unified-','rc-async-worker-config-',
  'rc-r205-retire-','rc-async-continuation-','rc-workflow-cli-','rc-profile-http-','rc-concurrency-smoke-',
  'rc012-private-core-compose-','rc012-private-native-',
  'rc-v102-worker-project-','rc-v102-worker-',
  'rc-v012-canary-','rc-v012-protected-failclosed-']);

// Test-only owner-private scratch; never adopt or repair an existing directory.
export async function makeOwnerPrivateTestTemp(prefix){
  if(!allowedPrefixes.has(prefix))
    throw Object.assign(Error('OWNER_PRIVATE_TEST_TEMP_CLASS_INVALID'),
      {code:'OWNER_PRIVATE_TEST_TEMP_CLASS_INVALID'});
  // Windows may expose TMP through an NTFS 8.3 alias outside the exact
  // owner-home admission tree. Every positive fixture is a fresh direct
  // child of the native owner's home; never broaden Host path authority.
  const parent=fs.realpathSync.native(process.platform==='win32'
    ?os.userInfo().homedir:os.tmpdir());
  if(process.platform!=='win32')return fs.mkdtempSync(path.join(parent,prefix));
  const target=path.join(parent,prefix+randomUUID());
  if(fs.existsSync(target))throw Object.assign(Error('OWNER_PRIVATE_TEST_TEMP_COLLISION'),
    {code:'OWNER_PRIVATE_TEST_TEMP_COLLISION'});
  await ensureWindowsMonitorDirectories([target],{create:true});
  return target;
}
