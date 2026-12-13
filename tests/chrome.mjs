// Optional smoke test. Only Node built-ins, an isolated Chrome profile, and local sockets.
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';

const chrome = process.env.CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const binary = process.argv[2] || 'target/release/4o2-drive';
const sdk = process.env.SDK && readFileSync(process.env.SDK);
const compat = process.env.COMPAT === '1';
const dir = mkdtempSync(join(tmpdir(), 'drive-chrome-'));
const state = ['--state-dir', dir];
const page = '/' + randomUUID();
let pairing, code, browser, drive;
const result = Promise.withResolvers();

async function check(bundle, code) {
  const pin = Uint8Array.from(atob(bundle.certSha256Base64), c => c.charCodeAt(0));
  const connect = () => new WebTransport(bundle.webtransportUrl, {
    serverCertificateHashes: [{algorithm: 'sha-256', value: pin}]
  });
  const session = connect();
  session.closed.catch(() => {});
  async function send(message) {
    const stream = await session.createBidirectionalStream();
    const writer = stream.writable.getWriter();
    await writer.write(new TextEncoder().encode(JSON.stringify({...message, token: bundle.token})));
    await writer.close();
    return JSON.parse(await new Response(stream.readable).text());
  }
  let status, answer;
  try {
    await session.ready;
    status = await send({op:'status'});
    answer = await send({op:'run', requestId:'chrome', taskId:'test', revision:1,
      systemPrompt:'Classify', input:'A puppy', maxTokens:32, budgetMs:15000,
      output:{kind:'labels', labels:['cat','dog']}, requireLocalOnly:true});
  } finally { session.close(); }
  pin[0] ^= 1;
  const wrong = connect();
  wrong.closed.catch(() => {});
  const rejected = await wrong.ready.then(() => false, () => true);
  wrong.close();
  const rest = await fetch(bundle.httpLoopbackUrl + '/v1/status', {
    headers: {Authorization:'Bearer ' + bundle.token}
  }).then(r => r.json());
  const result = {ready:status.backend?.ready, label:answer.outputLabel, rejected,
    http:rest.ok && rest.deviceId === bundle.deviceId};
  if (code) {
    O4O2.pairDevice(code);
    const options = {authOrigin:location.origin, localPolicy:'local-only',localBudgetMs:15000};
    const wt = await O4O2.connect('pets', options).run('A puppy');
    const httpOnly = {...bundle, webtransportUrl:null};
    const http = await O4O2.connect('pets',{...options,local:{companion:httpOnly}}).run('A puppy');
    result.sdk = [wt.source, wt.outputLabel, http.source, http.outputLabel];
    O4O2.unpairDevice(bundle.deviceId);
  }
  return result;
}

const server = createServer(async (req,res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  res.setHeader('content-type', 'application/json');
  if (req.url === '/4o2.js' && sdk) {
    res.setHeader('content-type','text/javascript');
    return res.end(sdk);
  }
  if (req.url === '/v1/tasks/pets/local-spec?v=2') {
    const labels = ['cat','dog'];
    return res.end(JSON.stringify({taskId:'pets', appId:'app', version:3, mode:'local-first',
      validatorVersion:2, systemPrompt:'Classify pets.', maxTokens:64, languages:['en'],
      expiresAt:Date.now()+900000, labels, output:{kind:'labels',labels}}));
  }
  if (req.url === '/v1/models') return res.end('{"data":[{"id":"mock"}]}');
  if (req.url === '/v1/chat/completions') return res.end(JSON.stringify({
    choices:[{finish_reason:'stop',message:{content:'{"label":"dog"}'}}]}));
  if (req.url === '/api/show') return res.end('{"details":{}}');
  if (req.url === '/api/chat') return res.end(JSON.stringify({done:true,message:{content:'{"label":"dog"}'}}));
  if (req.url === page) {
    res.setHeader('content-type', 'text/html');
    return res.end((sdk ? '<script src="/4o2.js"></script>' : '') +
      '<script>(' + check.toString() + ')(' + JSON.stringify(pairing) + ',' + JSON.stringify(code) +
      ').catch(e => ({error:String(e)})).then(v => fetch(location.pathname + "/result", {method:"POST",body:JSON.stringify(v)}))</script>');
  }
  if (req.url === page + '/result') { result.resolve(JSON.parse(body)); return res.end('{}'); }
  res.writeHead(404).end();
});
try {
  server.listen(0, '127.0.0.1');
  await once(server,'listening');
  const url = 'http://127.0.0.1:' + server.address().port;
  const upstream = process.env.OLLAMA_TEST_PORT ? 'http://127.0.0.1:' + Number(process.env.OLLAMA_TEST_PORT) : url;
  drive = spawn(binary, ['serve',...state,'--http-bind','127.0.0.1:0','--wt-bind','127.0.0.1:0',
    '--lan-ip','127.0.0.1','--upstream-url',upstream, '--model',process.env.TEST_MODEL || 'mock',
    ...(compat ? ['--backend','openai-compat','--trust-local-compat'] : [])], {stdio:['ignore','pipe','inherit']});
  const ready = createInterface({input:drive.stdout});
  await Promise.race([once(ready,'line'),once(drive,'exit').then(() => { throw Error('drive exited'); })]);
  pairing = JSON.parse(execFileSync(binary,['pair',...state,'--json']));
  if (sdk) code = execFileSync(binary,['pair',...state],{encoding:'utf8'}).split('\n').find(s => s.startsWith('4o2drive1_'));
  browser = spawn(chrome, ['--headless', '--no-first-run', '--no-proxy-server', '--disable-background-networking',
    '--user-data-dir=' + join(dir,'profile'), url + page], {stdio:'ignore'});
  browser.on('error', result.reject);
  const timer = setTimeout(() => result.reject(Error('Chrome smoke timed out')), 50000);
  const observed = await result.promise.finally(() => clearTimeout(timer));
  console.log(observed);
  const expected = {ready:true,label:'dog',rejected:true,http:true};
  if (sdk) expected.sdk = ['local-companion-wt','dog','local-companion-https','dog'];
  assert.deepEqual(observed,expected);
} finally {
  for (const proc of [browser,drive]) {
    if (proc && proc.exitCode === null && proc.kill()) await once(proc,'exit');
  }
  server.close();
  server.closeAllConnections();
  rmSync(dir,{recursive:true,force:true,maxRetries:3});
}
