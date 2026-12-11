// Shared presentation only: authorization keeps the *full* original route,
// Worker identity, native seat and owner epoch. Never grant from this text.
import {createHash} from 'node:crypto';

function shortLabel(value){
  if(value.length<=36)return value;
  return value.slice(0,25)+'… #'+createHash('sha256')
    .update(value).digest('hex').slice(0,8);
}
export function compactNativeOwnerBindingMessage({
  route,seatId,bindingId,pairScope,action
}){
  if(!['bind','revoke'].includes(action))throw new TypeError('INVALID_UI_ACTION');
  const binding=action==='bind';
  const lines=[
    binding?(pairScope?'Approve account/device owner binding?':
      'Approve this ChatGPT conversation binding?'):
      'Revoke this Commander owner binding?',
    'Device: '+shortLabel(route.hostId),
    'Profile: '+shortLabel(route.profileId),
    'Owner: '+shortLabel(route.principalId),
    (pairScope?'Pair: ':'Conversation: ')+shortLabel(route.conversationId),
    'OS seat: '+seatId,
    'Binding: '+bindingId.slice(0,12)
  ];
  if(binding)lines.push(pairScope?
    'Individual chats are not independently verified.':
    'Limited to this exact conversation.',
    'No tool grants or OS administrator rights. Deny unexpected requests.');
  else lines.push('Revocation is immediate. Rebinding requires new owner consent.');
  return lines.join('\n');
}
