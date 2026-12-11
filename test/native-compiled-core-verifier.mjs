#!/usr/bin/env node
// Dedicated native Core verification CLI; imported verification logic has no CLI dispatch.
import {verifyCompiledCore} from './native-compiled-core-verifier-core.mjs';
// CLI grammar is validated before any file read; the core independently
// verifies path types, source identities and every shipped byte.
const check=(condition,reason)=>{if(!condition)throw Error(reason);};

try {
    const args = process.argv.slice(2), options = new Map();
    for (let i = 0; i < args.length; i += 2) {
      check(i + 1 < args.length &&
        ['--core-root','--source-manifest','--expected-commit'].includes(args[i]) &&
        !options.has(args[i]), 'NATIVE_CORE_CLI_ARGUMENTS');
      options.set(args[i], args[i + 1]);
    }
    check(options.size === 3, 'NATIVE_CORE_CLI_REQUIRED_ARGUMENTS');
    console.log(JSON.stringify(verifyCompiledCore({
      coreRoot: options.get('--core-root'),
      sourceManifest: options.get('--source-manifest'),
      expectedCommit: options.get('--expected-commit')
    })));
  } catch (error) {
    console.error(JSON.stringify({ status: 'COMPILED_NATIVE_CORE_HASH_FAILED',
      reason: String(error?.message ?? error) }));
    process.exitCode = 2;
  }
