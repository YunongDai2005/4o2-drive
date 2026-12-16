// Drive's actual binary and a disposable Chrome profile. No model or public
// service is contacted. Set SDK to the directory containing the V2 modules.
import {execFileSync,spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createInterface} from 'node:readline';
import {randomUUID} from 'node:crypto';
import assert from 'node:assert/strict';

const chrome=process.env.CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const binary=process.argv[2] || 'target/release/4o2-drive';
const sdk=process.env.SDK;
const kind=process.env.BACKEND || 'ollama';
const dir=mkdtempSync(join(tmpdir(),'drive-chrome-'));
const state=['--state-dir',dir], page='/'+randomUUID();
let pairing,code,browser,device;
const result=Promise.withResolvers();

async function check(bundle,code,sdk,kind){
  const pin=Uint8Array.from(atob(bundle.certSha256Base64),c=>c.charCodeAt(0));
  const connect=()=>new WebTransport(bundle.webtransportUrl,{
    serverCertificateHashes:[{algorithm:'sha-256',value:pin}]
  });
  const session=connect();
  session.closed.catch(()=>{});
  let status;
  try {
    await session.ready;
    const {readable,writable}=await session.createBidirectionalStream();
    const writer=writable.getWriter();
    await writer.write(Uint8Array.of(0,...new TextEncoder().encode(bundle.token)));
    await writer.close();
    const bytes=new Uint8Array(await new Response(readable).arrayBuffer());
    if(bytes[1]!==200 || bytes[2]!==3) throw Error('Drive status');
    status=JSON.parse(new TextDecoder().decode(bytes.subarray(3)));
  } finally {session.close();}
  pin[0]^=1;
  const wrong=connect();
  wrong.closed.catch(()=>{});
  const rejected=await wrong.ready.then(()=>false,()=>true);
  wrong.close();
  const rest=await fetch(bundle.httpLoopbackUrl+'/v2/status',{
    headers:{Authorization:'Bearer '+bundle.token}
  }).then(r=>r.json());
  const result={ready:status.backend.ready,rejected,http:rest.deviceId===bundle.deviceId};
  if(sdk){
    const {drive,hybrid}=await import('/drive.mjs');
    result.sdk=[];
    for(const transport of ['http','wt']){
      const send=drive(code,transport);
      if(kind==='raw'){
        const n=2*1024*1024+31;
        const bytes=new Uint8Array(n).fill(253);bytes[n-1]=13;
        const res=await send('bytes',bytes,{signal:AbortSignal.timeout(10000)});
        const reply=new Uint8Array(await res.arrayBuffer());
        result.sdk.push(reply.length===n && reply.every((x,i)=>x===bytes[i]));
      }else{
        const pieces=[];
        const r=await hybrid(send,'Classify','A puppy',{onText:s=>pieces.push(s)});
        result.sdk.push(r.source==='drive' && r.outputText==='dog' && pieces.join('')==='dog');
      }
    }
  }
  return result;
}
const server=createServer(async(req,res)=>{
  if(req.headers.authorization) {result.reject(Error('private header reached fixture'));return res.writeHead(403).end();}
  if(req.url==='/' && kind==='raw') {req.pipe(res);return;}
  let body='';
  for await(const chunk of req)body+=chunk;
  if (sdk && ['/drive.mjs','/4o2.mjs'].includes(req.url)) {
    res.setHeader('content-type','text/javascript');
    return res.end(readFileSync(join(sdk,req.url)));
  }
  res.setHeader('content-type','application/json');
  if(req.url==='/v1/models')return res.end('{"data":[{"id":"mock"}]}');
  if(req.url==='/api/show')return res.end('{"details":{}}');
  if(['/api/chat','/v1/chat/completions'].includes(req.url)){
    const request=JSON.parse(body);
    if(!request.stream || request.messages[1].content!=='A puppy')return res.writeHead(400).end();
    if(kind==='ollama')return res.end('{"message":{"content":"d"}}\n{"message":{"content":"og"},"done":true}\n');
    res.setHeader('content-type','text/event-stream');
    return res.end('data: {"choices":[{"delta":{"content":"dog"}}]}\n\ndata: [DONE]\n\n');
  }
  if(req.url===page){
    res.setHeader('content-type','text/html');
    return res.end('<script>('+check+')('+[pairing,code,!!sdk,kind].map(x=>JSON.stringify(x)).join(',')+
      ').catch(e=>({error:String(e)})).then(v=>fetch(location.pathname+"/result",{method:"POST",body:JSON.stringify(v)}))</script>');
  }
  if(req.url===page+'/result'){result.resolve(JSON.parse(body));return res.end('{}');}
  res.writeHead(404).end();
});
try{
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  const url='http://127.0.0.1:'+server.address().port;
  device=spawn(binary,['serve',...state,'--http-bind','127.0.0.1:0','--wt-bind','127.0.0.1:0',
    '--lan-ip','127.0.0.1','--upstream-url',url,'--model','mock','--backend',kind,
    ...(kind==='openai-compat'?['--trust-local-compat']:[])],{stdio:['ignore','pipe','inherit']});
  await Promise.race([once(createInterface({input:device.stdout}),'line'),once(device,'exit').then(()=>{throw Error('drive exited');})]);
  pairing=JSON.parse(execFileSync(binary,['pair',...state,'--json']));
  code=execFileSync(binary,['pair',...state],{encoding:'utf8'}).split('\n').find(s=>s.startsWith('4o2drive2_'));
  browser=spawn(chrome,['--headless','--no-first-run','--no-proxy-server','--disable-background-networking',
    '--disable-component-update','--user-data-dir='+join(dir,'profile'),url+page],{stdio:'ignore'});
  browser.on('error',result.reject);
  const timer=setTimeout(()=>result.reject(Error('Chrome smoke timed out')),35000);
  const observed=await result.promise.finally(()=>clearTimeout(timer));
  console.log(kind,observed);
  assert.deepEqual(observed,{ready:true,rejected:true,http:true,...sdk&&{sdk:[true,true]}});
}finally{
  for(const proc of [browser,device]) if(proc && proc.exitCode===null && proc.kill())await once(proc,'exit');
  server.close();
  server.closeAllConnections();
  rmSync(dir,{recursive:true,force:true,maxRetries:3});
}
