// Test-only Node preload. A fixture process can emulate an OS user home
// without writing profiles into a real owner's account or trusting HOME.
import os from 'node:os';
import path from 'node:path';

const synthetic = process.env.RC_TEST_SYNTHETIC_NATIVE_HOME;
delete process.env.RC_TEST_SYNTHETIC_NATIVE_HOME;
if (typeof synthetic !== 'string' || !path.isAbsolute(synthetic))
  throw new Error('TEST_NATIVE_OWNER_HOME_INVALID');
const nativeUserInfo = os.userInfo.bind(os);
os.userInfo = (...args) => Object.freeze({ ...nativeUserInfo(...args), homedir: synthetic });
