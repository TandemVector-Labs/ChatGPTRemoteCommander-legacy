// A local browser endpoint is untrusted until it is pinned to the native
// driver's port and expected control-plane route. Never forward credentials.
const UUID=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
function invalid(code){throw new Error(code);}

export function pinCdpLoopbackEndpoint(value,expectedPort){
  if(typeof value!=='string'||value.length>512||value.length<25
    ||!Number.isSafeInteger(expectedPort)||expectedPort<1||expectedPort>65535)
    invalid('BROWSER_CDP_ENDPOINT_UNTRUSTED');
  let u;
  try{u=new URL(value);}catch{invalid('BROWSER_CDP_ENDPOINT_UNTRUSTED');}
  if(u.protocol!=='ws:'||!['127.0.0.1','localhost','[::1]'].includes(u.hostname)
    ||u.port!==String(expectedPort)||u.username||u.password||u.search||u.hash
    ||!u.pathname.startsWith('/devtools/browser/')
    ||!UUID.test(u.pathname.slice('/devtools/browser/'.length)))
    invalid('BROWSER_CDP_ENDPOINT_UNTRUSTED');
  // Never resolve a hostname supplied by the JSON endpoint.
  return 'ws://127.0.0.1:'+expectedPort+u.pathname;
}

export function validateWebDriverSessionId(value){
  // W3C session IDs are UUIDs. Keep opaque single-segment synthetic/driver
  // implementations compatible, but never allow /, dot, %, query or fragment.
  if(typeof value!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(value))
    invalid('BROWSER_WEBDRIVER_SESSION_UNTRUSTED');
  return value;
}
