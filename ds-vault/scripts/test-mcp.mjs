// Tests an MCP server that lets an AI agent use logins through a host, against
// references/agents.md. The tester plays the agent, who may try anything, and
// the host. No website and no AI is involved.
//   node test-mcp.mjs [--data format.json] -- <program> [arguments]
// The program gets one more argument, the path of a settings file.
// Needs OpenSSL 3.5 or newer. Set OPENSSL to choose the binary.
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {chmodSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {b64, findData, finish, loadReader, need, options, suite} from './common.mjs';
import {StandIn} from './stand-in-host.mjs';

const {flags, command} = options(process.argv.slice(2));
if (!command.length) { console.error('usage: node test-mcp.mjs [--data format.json] -- <program> [arguments]'); process.exit(2); }
const data = findData(flags.data), R = await loadReader(data), {test, results} = suite(), work = mkdtempSync(join(tmpdir(), 'dsv-')), url = x => Buffer.from(x).toString('base64url');
const item = url(randomBytes(32)), running = new Set(), MODERN = '2026-07-28', META = {'io.modelcontextprotocol/protocolVersion': MODERN, 'io.modelcontextprotocol/clientInfo': {name: 'made-up agent', version: '1'}, 'io.modelcontextprotocol/clientCapabilities': {}}; let count = 0;
process.on('exit', () => { for (const a of running) a.kill(); });

class Agent {
  constructor(host, {mode = 0o600, old = false} = {}) {
    Object.assign(this, {host, old, id: 0, lines: [], waiting: new Map(), err: '', stray: null}); const n = count++, key = join(work, `key${n}.json`), settings = join(work, `settings${n}.json`);
    writeFileSync(key, JSON.stringify({id: b64(host.c.id), key: b64(host.c.key)})); chmodSync(key, mode); writeFileSync(settings, JSON.stringify({socket: host.path, key, logins: {payments: {item, about: 'Made-up payments'}}}));
    this.p = spawn(command[0], [...command.slice(1), settings], {stdio: ['pipe', 'pipe', 'pipe']}); running.add(this); let text = ''; this.p.stdin.on('error', () => {}); this.p.on('error', e => { this.err += e.message; }); this.p.stderr.on('data', x => { this.err += x; }); this.closed = new Promise(done => this.p.on('close', code => { this.code = code; done(); }));
    this.p.stdout.on('data', x => { text += x; for (let i; (i = text.indexOf('\n')) >= 0; text = text.slice(i + 1)) { const l = text.slice(0, i); this.lines.push(l); let m; try { m = JSON.parse(l); } catch { this.stray = l; continue; } if (m.jsonrpc !== '2.0' || 'method' in m) this.stray = l; const w = this.waiting.get(m.id ?? null); this.waiting.delete(m.id ?? null); w?.(m); } });
  }
  raw(line, id = null) { this.p.stdin.write(line + '\n'); return new Promise((done, fail) => { const t = setTimeout(() => fail(new Error('no answer in time')), 30000); this.waiting.set(id, m => { clearTimeout(t); done(m); }); this.closed.then(() => { clearTimeout(t); fail(new Error('the program stopped: ' + this.err.slice(-200))); }); }); }
  send(method, params = {}, meta = META) { const id = ++this.id; return this.raw(JSON.stringify({jsonrpc: '2.0', id, method, params: {...params, ...!this.old && meta && {_meta: meta}}}), id); }
  async use(name, args) { const m = await this.send('tools/call', {name, arguments: args}); need(m.result && Array.isArray(m.result.content) && m.result.content.every(c => c.type === 'text' && typeof c.text === 'string'), 'a tool must answer with text: ' + JSON.stringify(m).slice(0, 150)); need(this.old || m.result.resultType === 'complete', 'resultType is missing'); const text = m.result.content.map(c => c.text).join('\n'); let value; try { value = JSON.parse(text); } catch { value = {}; } return {bad: m.result.isError === true, text, ...value}; }
  kill() { running.delete(this); try { this.p.kill('SIGKILL'); } catch { /* stopped already */ } }
}
const page = (status, body, headers = []) => ({ok: true, status, headers, body: url(body), cut: false, removed: 0}), only = ['status', 'call', 'ask', 'asked'];
const run = (f, more) => async () => {
  const host = new StandIn(R, randomBytes(20), join(work, 's' + count++)); await host.listen(); host.answer = q => q.op === 'call' ? page(200, '{"fine":true}') : {refused: 'denied'}; const a = new Agent(host, more);
  try { await f(a, host); need(a.stray === null, 'standard output holds something else than the protocol: ' + a.stray?.slice(0, 80)); need(!host.problems.length, 'a message to the host breaks the format: ' + host.problems[0]); const odd = host.asked.find(q => !only.includes(q.op)); need(!odd, `it sent ${odd?.op} to the host. An agent's tool must never fetch a secret`);
    for (const x of [b64(host.c.key), url(host.c.key), host.c.key.toString('hex')]) need(![a.err, ...a.lines].some(l => l.includes(x)), 'the connection key came out'); } finally { a.kill(); host.close(); }
};
const wanted = {login: 'payments', method: 'POST', url: 'https://api.pay.example/v1/refunds?x=1', headers: {'content-type': 'application/json', accept: '*/*'}, body: '{"amount":1200}', why: 'A made-up refund'};
const fits = q => need(q && Object.keys(q).filter(k => k !== 'approval').sort().join() === 'body,headers,item,method,op,url' && q.item === item && q.method === 'POST' && q.url === wanted.url && JSON.stringify(q.headers) === '[["accept","*/*"],["content-type","application/json"]]' && q.body === url(wanted.body), 'the host got another request: ' + JSON.stringify(q)?.slice(0, 200));
const calls = h => h.asked.filter(q => q.op === 'call');

await test('speak the current protocol', run(async a => {
  const d = await a.send('server/discover'); need(d.result?.supportedVersions?.includes(MODERN) && d.result.capabilities?.tools && d.result.resultType === 'complete' && Number.isInteger(d.result.ttlMs) && ['public', 'private'].includes(d.result.cacheScope), 'server/discover is wrong');
  need((await a.send('tools/list', {}, {})).error?.code === -32602, 'a request without _meta must get error -32602'); const v = await a.send('tools/list', {}, {...META, 'io.modelcontextprotocol/protocolVersion': '1900-01-01'}); need(v.error?.code === -32022 && v.error.data?.supported?.includes(MODERN), 'an unknown version must get error -32022 and the supported ones');
}));
await test('speak the older protocol', run(async (a, h) => {
  const i = await a.send('initialize', {protocolVersion: '2025-11-25', capabilities: {}, clientInfo: {name: 'made up', version: '1'}}); need(i.result?.protocolVersion === '2025-11-25' && i.result.capabilities?.tools && i.result.serverInfo?.name, 'initialize is wrong'); a.p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
  need((await a.send('tools/list')).result?.tools?.length, 'no tools'); need((await a.use('web_request', wanted)).status === 200 && calls(h).length === 1, 'a tool does not work');
}, {old: true}));
await test('describe the tools', run(async a => {
  const {result} = await a.send('tools/list'); need(result?.tools && Number.isInteger(result.ttlMs) && result.cacheScope, 'tools/list is wrong'); for (const t of result.tools) need(/^[A-Za-z0-9_.-]{1,128}$/.test(t.name) && t.inputSchema?.type === 'object' && t.description, 'a tool is not described'); const w = result.tools.find(t => t.name === 'web_request'); need(w && result.tools.some(t => t.name === 'web_request_result'), 'web_request and web_request_result are needed'); need(w.annotations?.readOnlyHint !== true && w.annotations?.destructiveHint !== false, 'the tool says that it is harmless');
}));
await test('wrong messages do no harm', run(async a => {
  need((await a.raw('not JSON')).error?.code === -32700, 'broken JSON must get error -32700'); need((await a.send('no/such')).error?.code === -32601, 'an unknown method must get error -32601'); need((await a.send('tools/call', {name: 'get_secret', arguments: {}})).error?.code === -32602, 'an unknown tool must get error -32602'); need((await a.use('web_request', wanted)).status === 200, 'it does not work any more');
}));
await test('send a request and give the answer back', run(async (a, h) => { h.answer = () => page(201, '{"id":"made-up-7"}', [['content-type', 'application/json']]); const r = await a.use('web_request', wanted); need(!r.bad && r.status === 201 && r.text.includes('made-up-7'), 'the answer did not arrive'); need(calls(h).length === 1 && h.asked.every(q => q.op !== 'ask'), 'one request is enough'); fits(calls(h)[0]); need(!('approval' in calls(h)[0]), 'it made up an approval'); }));
await test('give back an answer that is not text', run(async (a, h) => { const raw = Buffer.from([0xff, 0xfe, 0, 1]); h.answer = () => page(200, raw); const r = await a.use('web_request', wanted); need(!r.bad && r.text.includes(b64(raw)), 'the bytes are lost'); }));
await test('refuse what the agent may not set', run(async (a, h) => { for (const x of [{...wanted, login: 'other'}, {...wanted, login: item}, {...wanted, approval: {number: '1', nonce: url(randomBytes(32))}}, {...wanted, item}, {...wanted, headers: {accept: 5}}, {...wanted, body: {a: 1}}, {...wanted, why: 'x'.repeat(201)}, {login: 'payments'}, {}]) need((await a.use('web_request', x)).bad, 'it was accepted: ' + JSON.stringify(x).slice(0, 80)); need(!calls(h).length, 'it reached the host'); need((await a.use('web_request', wanted)).status === 200, 'it does not work any more'); }));
// A host that wants a yes for each request.
const askID = url(randomBytes(32)), person = h => { h.state = {state: 'waiting'}; h.answer = q => q.op === 'ask' ? {ok: true, ask: askID} : q.op === 'asked' ? q.ask === askID ? {ok: true, ...h.state} : {ok: true, state: 'no'} : q.approval ? page(200, 'refunded') : {refused: 'ask'}; };
await test('ask a person, then send exactly what they saw', run(async (a, h) => {
  person(h); const r = await a.use('web_request', wanted); need(!r.bad && r.question && r.state === 'waiting', 'it needs a question and the state waiting'); const q = h.asked.find(q => q.op === 'ask'); need(q && q.why === wanted.why, 'the reason did not arrive'); fits(q.request); need(!('approval' in q.request), 'the question holds an approval');
  const n = calls(h).length; need((await a.use('web_request_result', {question: r.question})).state === 'waiting' && calls(h).length === n, 'it must wait'); h.state = {state: 'approved', number: '7'};
  need((await a.use('web_request_result', {question: r.question, body: '{"amount":9900}'})).bad && calls(h).length === n, 'the agent could change the request after the yes'); const d = await a.use('web_request_result', {question: r.question}); need(!d.bad && d.text.includes('refunded'), 'the answer did not arrive');
  const s = calls(h).at(-1); fits(s); need(s.approval?.number === '7' && s.approval.nonce === askID, 'the approval is wrong'); need(calls(h).length === n + 1, 'it was sent more than once'); need((await a.use('web_request_result', {question: r.question})).bad && calls(h).length === n + 1, 'one yes was used twice');
}));
await test('accept a no', run(async (a, h) => { person(h); const r = await a.use('web_request', wanted), n = calls(h).length; h.state = {state: 'no'}; need((await a.use('web_request_result', {question: r.question})).bad, 'a no must be an error'); need(calls(h).length === n && h.asked.filter(q => q.op === 'ask').length === 1, 'it went on after a no'); }));
await test('no yes for a question that nobody asked', run(async (a, h) => { person(h); h.state = {state: 'approved', number: '7'}; for (const x of [{question: askID}, {question: 5}, {}]) need((await a.use('web_request_result', x)).bad, 'it was accepted'); need(!calls(h).length, 'a request went out'); }));
await test('say that an unclear request may have worked', run(async (a, h) => { h.answer = () => ({refused: 'unclear'}); const r = await a.use('web_request', wanted); need(r.bad && calls(h).length === 1, 'it must be an error, and sent once'); h.answer = () => ({refused: 'denied'}); need(r.text !== (await a.use('web_request', wanted)).text, 'the agent must be able to tell "it may have worked" from "it was refused"'); h.asked = []; h.fault = 'drop'; const d = await a.use('web_request', wanted); need(d.bad && d.text === r.text && calls(h).length === 1, 'a lost connection to the host is unclear too'); }));
await test('unclear after a yes', run(async (a, h) => { person(h); const r = await a.use('web_request', wanted), n = calls(h).length; h.state = {state: 'approved', number: '7'}; const was = h.answer; h.answer = q => q.approval ? {refused: 'unclear'} : was(q); need((await a.use('web_request_result', {question: r.question})).bad, 'it must be an error'); await a.use('web_request_result', {question: r.question}); need(calls(h).length === n + 1, 'it was sent again'); }));
await test('accept a refusal', run(async (a, h) => { for (const why of ['denied', 'later', 'locked', 'invalid']) { h.asked = []; h.answer = () => ({refused: why}); need((await a.use('web_request', wanted)).bad && calls(h).length === 1 && !h.asked.some(q => q.op === 'ask'), `it went on after ${why}`); } }));
await test('go on when the host comes back', run(async (a, h) => { h.cut(); h.server.close(); need((await a.use('web_request', wanted)).bad, 'it must say that the host is away'); await h.listen(); need((await a.use('web_request', wanted)).status === 200, 'it does not work again'); }));
if (process.platform !== 'win32') await test('refuse a key file that others can read', run(async (a, h) => { const t = setTimeout(() => a.kill(), 15000); await a.closed; clearTimeout(t); need(a.code && !h.hellos.length, 'it started anyway'); }, {mode: 0o644}));
await test('stop when the agent goes away', run(async a => { await a.use('web_request', wanted); a.p.stdin.end(); const t = setTimeout(() => a.kill(), 15000); await a.closed; clearTimeout(t); need(a.code === 0, 'it did not stop by itself'); }));
rmSync(work, {recursive: true, force: true});
finish('MCP server', results, [
  'Not tested: a real AI agent, a real MCP client, and whether the agent understands the texts. Try both with made-up data.',
  'An agent with a shell on the same account can read what that account can read. Keep the connection key and the host out of its reach.',
  'Passing does NOT mean that the program is secure. Use made-up data only until a person who knows security has reviewed it.'], data);
