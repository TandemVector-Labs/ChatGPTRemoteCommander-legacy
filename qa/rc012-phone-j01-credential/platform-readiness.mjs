// Read-only platform authenticator capability classification. QA ONLY.
// This can NEVER enroll a principal, prove an owner/seat or approve J01/Worker.
// Availability is an OS hint, not a protected transaction authorization.
import {isProxy} from 'node:util/types';

const SCHEMA='rc012-native-platform-readiness-v1';
const FIELDS=['schema','status','available','hresult'];
const STATUSES=new Set(['AVAILABLE','UNAVAILABLE','API_ERROR','UNSUPPORTED_OS']);

function unavailable(){
  return Object.freeze({
    schema:SCHEMA,status:'PROBE_INVALID',platformAuthenticatorAvailable:false,
    requiresBluetoothForProbe:false,requiresTailscaleForProbe:false,
    ownerEnrolled:false,ownerAuthenticated:false,
    trustedOperationDisplayed:false,grantIssued:false,privilegedGuiAdmitted:false
  });
}

export function classifyPlatformAuthenticatorReadiness(input){
  try{
    if(!input||typeof input!=='object'||Array.isArray(input)||isProxy(input)||
       ![Object.prototype,null].includes(Object.getPrototypeOf(input)))
      return unavailable();
    const keys=Reflect.ownKeys(input);
    if(keys.length!==FIELDS.length||
       keys.some(k=>typeof k!=='string'||!FIELDS.includes(k)))return unavailable();
    const p=Object.create(null);
    for(const k of FIELDS){
      const d=Object.getOwnPropertyDescriptor(input,k);
      if(!d||!d.enumerable||!Object.hasOwn(d,'value'))return unavailable();
      p[k]=d.value;
    }
    if(p.schema!==SCHEMA||!STATUSES.has(p.status)||
       typeof p.available!=='boolean'||
       (p.hresult!==null&&(!Number.isInteger(p.hresult)||
         p.hresult < -2147483648||p.hresult > 2147483647)))
      return unavailable();
    const success=p.status==='AVAILABLE'||p.status==='UNAVAILABLE';
    if(success&&(p.hresult!==0||p.available!==(p.status==='AVAILABLE')))
      return unavailable();
    if(!success&&(p.available||p.status==='UNSUPPORTED_OS'&&p.hresult!==null||
      p.status==='API_ERROR'&&p.hresult===0))
      return unavailable();
    return Object.freeze({
      schema:SCHEMA,status:p.status,
      platformAuthenticatorAvailable:p.status==='AVAILABLE',
      requiresBluetoothForProbe:false,requiresTailscaleForProbe:false,
      ownerEnrolled:false,ownerAuthenticated:false,
      trustedOperationDisplayed:false,grantIssued:false,privilegedGuiAdmitted:false
    });
  }catch{return unavailable();}
}
