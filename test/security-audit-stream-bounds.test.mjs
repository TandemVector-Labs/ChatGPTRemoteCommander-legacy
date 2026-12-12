import test from 'node:test';
import assert from 'node:assert/strict';
import {makeHistoryScanner,MAX_HISTORY_LINE_BYTES} from '../tools/security-audit-stream-scanner.mjs';

const bounded=(rules=[],lineLimit=64)=>makeHistoryScanner(rules,{lineLimit});
const tooLong=/SECURITY_AUDIT_HISTORY_LINE_TOO_LONG/;

test('newline-terminated LF and CRLF lines enforce exact byte boundary before scan',()=>{
  for(const eol of ['\n','\r\n']){
    for(const split of [false,true]){
      const exact='A'.repeat(64-Buffer.byteLength(eol))+eol;
      const scanner=bounded();
      if(split){
        scanner.write(exact.slice(0,23));
        scanner.write(exact.slice(23,exact.length-1));
        scanner.write(exact.slice(-1));
      }else scanner.write(exact);
      assert.equal(scanner.finish().size,0);
      const over='A'.repeat(65-Buffer.byteLength(eol))+eol;
      const rejected=bounded();
      if(split){
        rejected.write(over.slice(0,22));
        assert.throws(()=>rejected.write(over.slice(22)),tooLong);
      }else assert.throws(()=>rejected.write(over),tooLong);
    }
  }
});

test('a complete overlong line is rejected before invoking secret regexes',()=>{
  const guardedRule=['guarded',{get source(){throw Error('UNBOUNDED_LINE_SCANNED');},
    get flags(){throw Error('UNBOUNDED_LINE_SCANNED');}}];
  const scanner=bounded([guardedRule]);
  assert.throws(()=>scanner.write('X'.repeat(65)+'\n'),tooLong);
});

test('unterminated line and multiple lines in one chunk preserve limit',()=>{
  const exact=bounded();
  exact.write('A'.repeat(64));
  assert.equal(exact.finish().size,0);
  const overflow=bounded();
  overflow.write('A'.repeat(64));
  assert.throws(()=>overflow.write('B'),tooLong);
  const many=bounded();
  many.write('A'.repeat(63)+'\n'+'B'.repeat(62)+'\r\n');
  assert.equal(many.finish().size,0);
});

test('UTF-8 multi-byte characters count bytes, not only JavaScript code units',()=>{
  const exact=bounded();
  exact.write('é'.repeat(31)+'\r\n');
  assert.equal(exact.finish().size,0);
  const overflow=bounded();
  assert.throws(()=>overflow.write('é'.repeat(32)+'\n'),tooLong);
});

test('secret pattern at the line boundary remains detected without echoing bytes',()=>{
  const marker='-----BEGIN ' + 'RSA PRIVATE KEY-----';
  const rules=[['Private key block',new RegExp('-----BEGIN ' +
    '(?:RSA |EC |OPENSSH )?' + 'PRIVATE KEY-----','i')]];
  const line='.'.repeat(128-Buffer.byteLength(marker)-1)+marker+'\n';
  const scanner=bounded(rules,128);
  scanner.write(line.slice(0,37));
  scanner.write(line.slice(37));
  assert.deepEqual([...scanner.finish()],['Private key block']);
  const rejected=bounded(rules,128);
  assert.throws(()=>rejected.write('X'+line),tooLong);
});

test('cross-chunk and cross-line detection remains fail-closed',()=>{
  const rules=[
    ['Tunnel identifier',new RegExp('tunnel' + '_' + '[0-9a-f]{32}')],
    ['Bearer token literal',new RegExp('Bearer\\s+' + '[A-Za-z0-9._-]{20,}')]
  ];
  const scanner=bounded(rules,128);
  scanner.write('tunnel'+'_0123456789abcdef');
  scanner.write('0123456789abcdef\nBearer \n');
  scanner.write('Z'.repeat(24)+'\n');
  assert.deepEqual([...scanner.finish()].sort(),['Bearer token literal','Tunnel identifier']);
});

test('production default retains exact 16 MiB line cap, including final LF',()=>{
  const exact=makeHistoryScanner([]);
  exact.write('X'.repeat(MAX_HISTORY_LINE_BYTES-1)+'\n');
  assert.equal(exact.finish().size,0);
  const over=makeHistoryScanner([]);
  assert.throws(()=>over.write('Y'.repeat(MAX_HISTORY_LINE_BYTES)+'\n'),tooLong);
});

test('caller cannot weaken the production cap or submit non-string chunks',()=>{
  assert.throws(()=>makeHistoryScanner([],{lineLimit:MAX_HISTORY_LINE_BYTES+1}),
    /SECURITY_AUDIT_HISTORY_LIMIT_INVALID/);
  assert.throws(()=>makeHistoryScanner([],{lineLimit:0}),
    /SECURITY_AUDIT_HISTORY_LIMIT_INVALID/);
  assert.throws(()=>bounded().write(Buffer.from('input')),
    /SECURITY_AUDIT_HISTORY_CHUNK_INVALID/);
});
