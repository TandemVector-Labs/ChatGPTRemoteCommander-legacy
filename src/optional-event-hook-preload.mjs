// Check the entry module again in the child before Node evaluates it.
import { register } from 'node:module';
import { pathToFileURL } from 'node:url';
import { readPinnedRelayScript, RELAY_DIGEST_ENV } from './optional-event-hook.mjs';

const file = process.argv[1];
const digest = process.env[RELAY_DIGEST_ENV];
delete process.env[RELAY_DIGEST_ENV];
const source = readPinnedRelayScript(file, digest);
register(new URL('./optional-event-hook-loader.mjs', import.meta.url), {
  data: { file, url: pathToFileURL(file).href, source }
});
