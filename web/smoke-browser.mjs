// SPDX-License-Identifier: MIT
// Optional Chromium/Edge smoke test of the real local HTML, using native Web Crypto and
// DevTools only on an ephemeral loopback port. No package install or network service.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname, basename } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { canonical, fingerprint, signatureMessage, verifyCoverage, SNAPSHOT, HISTORY, PINS } from '../packages/coverage/coverage.mjs';

const executable = process.argv[2];
if (!executable || !existsSync(executable) || process.argv.length !== 3) {
  console.error('Usage: node web/smoke-browser.mjs "/path/to/chromium-or-msedge"');
  process.exit(2);
}
const html = fileURLToPath(new URL('index.html', import.meta.url));
const base = realpathSync(tmpdir());
const work = mkdtempSync(join(base, 'predator-browser-'));
const profile = join(work, 'profile');
const downloads = join(work, 'downloads');
mkdirSync(downloads);
let child;
let ws;
let browserLog = '';
let callId = 0;
let errorLog = [];
const pending = new Map();
const remoteRequests = [];
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, label, timeout = 15000) {
  const deadline = Date.now() + timeout;
  let error;
  while (Date.now() < deadline) {
    try {
      const result = await fn();
      if (result) return result;
    } catch (e) { error = e; }
    await sleep(80);
  }
  throw new Error('Timed out: ' + label + (error ? ' (' + error.message + ')' : ''));
}
function call(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = ++callId;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error('DevTools call timed out: ' + method));
    }, 10000);
    pending.set(id, {resolve, reject, timer});
    ws.send(JSON.stringify({id, method, params}));
  });
}
async function evaluate(expression) {
  const r = await call('Runtime.evaluate', {expression, returnByValue:true, awaitPromise:true});
  if (r.exceptionDetails) throw new Error('Page evaluation failed: ' + r.exceptionDetails.text);
  return r.result.value;
}
const byId = id => 'document.getElementById(' + JSON.stringify(id) + ')';
const text = query => 'document.querySelector(' + JSON.stringify(query) + ')?.textContent';
async function click(query) {
  assert.equal(await evaluate('(() => {const e=document.querySelector(' + JSON.stringify(query) + '); if(!e || e.disabled) return false; e.click(); return true})()'), true, query);
}
async function setFile(id, path) {
  const result = await call('DOM.getDocument');
  const node = await call('DOM.querySelector', {nodeId:result.root.nodeId, selector:'#' + id});
  assert.ok(node.nodeId, 'File input exists: ' + id);
  await call('DOM.setFileInputFiles', {nodeId:node.nodeId, files:[path]});
}
async function importFiles(history, pins, key) {
  await click('#open-import');
  await setFile('history-file', history);
  await setFile('pins-file', pins);
  await setFile('key-file', key);
  await click('#verify-import');
}
const sha256 = value => 'sha256:' + createHash('sha256').update(value).digest('hex');
function save(name, value) {
  const path = join(work, name);
  writeFileSync(path, value);
  return path;
}
function fixtures() {
  const pair = generateKeyPairSync('ed25519');
  const key = pair.publicKey.export({type:'spki', format:'pem'});
  const keyPin = sha256(pair.publicKey.export({type:'spki', format:'der'}));
  const rows = Array.from({length:85}, (_, i) => ({
    asset:'asset-' + String(i).padStart(2,'0'), check:'baseline', answer:'matches',
    context:sha256('context'), evidence:sha256('synthetic-' + i), observed_ms:1000,
    expires_ms:5000, cached:false,
  }));
  const statement = {schema:SNAPSHOT, assessment:'browser-smoke', sequence:0, previous:null,
    at_ms:2000, complete:true, source_digest:sha256('source'), rows};
  const envelope = {alg:'ed25519', statement, signature:sign(null, signatureMessage(statement), pair.privateKey).toString('hex')};
  const history = {schema:HISTORY, snapshots:[envelope]};
  const pins = {schema:PINS, assessment:'browser-smoke', key:keyPin, head:fingerprint(envelope),
    baseline:fingerprint(envelope), cutoff_ms:3000};
  const historyText = canonical(history), pinsText = canonical(pins);
  const expected = verifyCoverage(historyText, pinsText, key);
  const mutated = JSON.parse(historyText);
  mutated.snapshots[0].statement.rows[0].answer = 'different';
  const wrongKey = generateKeyPairSync('ed25519').publicKey.export({type:'spki', format:'pem'});
  return {history:save('history.json', historyText), pins:save('pins.json', pinsText), key:save('producer.pem', key),
    mutated:save('tampered.json', canonical(mutated)), wrongKey:save('wrong.pem', wrongKey), expected};
}
const passes = [];
try {
  child = spawn(resolve(executable), [
    '--headless=new', '--disable-gpu', '--disable-background-networking',
    '--disable-component-update', '--disable-default-apps', '--disable-sync', '--no-first-run',
    '--no-default-browser-check', '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0',
    '--user-data-dir=' + profile, 'about:blank',
  ], {windowsHide:true, stdio:['ignore','ignore','pipe']});
  child.on('error', e => { browserLog += e.message; });
  child.stderr.on('data', b => { browserLog = (browserLog + b.toString()).slice(-4000); });
  const port = await until(() => {
    if (child.exitCode !== null) throw new Error('Browser process exited: ' + child.exitCode);
    const active = join(profile, 'DevToolsActivePort');
    if (!existsSync(active)) return null;
    const value = Number(readFileSync(active, 'utf8').split(/\r?\n/)[0]);
    return Number.isInteger(value) && value > 0 && value <= 65535 ? value : null;
  }, 'browser loopback DevTools port');
  const endpoint = 'http://127.0.0.1:' + port;
  const version = await (await fetch(endpoint + '/json/version', {signal:AbortSignal.timeout(5000)})).json();
  const target = await until(async () => {
    const list = await (await fetch(endpoint + '/json/list', {signal:AbortSignal.timeout(2000)})).json();
    return list.find(t => t.type === 'page' && t.webSocketDebuggerUrl);
  }, 'browser page');
  const address = new URL(target.webSocketDebuggerUrl);
  assert.equal(address.hostname, '127.0.0.1');
  assert.equal(Number(address.port), port);
  ws = new WebSocket(address);
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('DevTools connection timeout')), 10000);
    ws.addEventListener('open', () => {clearTimeout(timer); resolve();}, {once:true});
    ws.addEventListener('error', () => {clearTimeout(timer); reject(new Error('DevTools connection failed'));}, {once:true});
  });
  ws.addEventListener('message', event => {
    const result = JSON.parse(event.data);
    if (result.id) {
      const request = pending.get(result.id);
      if (!request) return;
      clearTimeout(request.timer); pending.delete(result.id);
      if (result.error) request.reject(new Error(result.error.message));
      else request.resolve(result.result ?? {});
    } else if (result.method === 'Network.requestWillBeSent') {
      const url = result.params.request.url;
      if (/^(?:https?|wss?):/i.test(url)) remoteRequests.push(url);
    } else if (result.method === 'Runtime.exceptionThrown') {
      errorLog.push(result.params.exceptionDetails.text);
    }
  });
  await call('Page.enable');
  await call('Runtime.enable');
  await call('Network.enable');
  await call('Network.setBlockedURLs', {urls:['http://*','https://*','ws://*','wss://*']});
  await call('Page.setDownloadBehavior', {behavior:'allow', downloadPath:downloads});
  await call('Page.navigate', {url:pathToFileURL(html).href});
  await until(() => evaluate('document.querySelector(".trust-strip")?.textContent.includes("Integrity verified")'), 'synthetic review verified');
  assert.equal(await evaluate('location.protocol'), 'file:');
  assert.equal(await evaluate('document.querySelector(".trust-strip")?.textContent.includes("Custody not assessed")'), true);
  passes.push('native local-file Web Crypto verifies the synthetic review');

  for (const view of ['Overview','Findings','Compare','Coverage','Timeline','Evidence','Trust','Reports']) {
    await click('button[data-view="' + view + '"]');
    assert.equal(await evaluate('document.querySelector("button[aria-current=page]").dataset.view'), view);
    assert.equal(await evaluate('document.querySelector(".trust-strip")?.textContent.includes("Custody not assessed")'), true);
  }
  passes.push('eight review views retain trust context');
  await click('#clear-review');
  assert.equal(await evaluate('document.querySelector(".trust-strip") === null'), true);
  assert.equal(await evaluate(byId('notice') + '.textContent.includes("cleared")'), true);
  passes.push('clear removes the verified review');

  const sample = fixtures();
  await importFiles(sample.history, sample.pins, sample.key);
  await until(() => evaluate(text('#view-title') + ' === "browser-smoke"'), 'independent generated history imported');
  await click('button[data-view="Findings"]');
  assert.equal(await evaluate('document.querySelectorAll(".card-list article").length'), 40);
  await evaluate('Array.from(document.querySelectorAll(".pager button")).find(b=>b.textContent==="Next page").click()');
  assert.equal(await evaluate('document.querySelectorAll(".card-list article").length'), 40);
  await evaluate('Array.from(document.querySelectorAll(".pager button")).find(b=>b.textContent==="Next page").click()');
  assert.equal(await evaluate('document.querySelectorAll(".card-list article").length'), 5);
  assert.equal(await evaluate('Array.from(document.querySelectorAll(".pager button")).find(b=>b.textContent==="Next page").disabled'), true);
  await evaluate('(() => { const q=document.querySelector("input[type=search]"); q.value="asset-84"; q.dispatchEvent(new Event("input",{bubbles:true})); })()');
  assert.equal(await evaluate('document.querySelectorAll(".card-list article").length'), 1);
  assert.equal(await evaluate('document.querySelector(".card-list article").textContent.includes("asset-84")'), true);
  passes.push('85-row native import, three pages and search filtering');

  await click('button[data-view="Reports"]');
  await evaluate('Array.from(document.querySelectorAll("button")).find(b=>b.textContent==="Download review JSON").click()');
  const report = join(downloads,'assessment-review.json');
  await until(() => existsSync(report), 'canonical JSON download');
  assert.equal(readFileSync(report,'utf8'), canonical(sample.expected) + '\n');
  await evaluate('Array.from(document.querySelectorAll("button")).find(b=>b.textContent==="Download checksum").click()');
  const checksum = join(downloads,'assessment-review.sha256.txt');
  await until(() => existsSync(checksum), 'checksum download');
  assert.equal(readFileSync(checksum,'utf8'), fingerprint(sample.expected) + '\n');
  passes.push('downloaded native browser report and checksum match native CLI verifier bytes');

  for (const [name, file, key] of [['tampered history',sample.mutated,sample.key],['wrong key',sample.history,sample.wrongKey]]) {
    await importFiles(file, sample.pins, key);
    await until(() => evaluate(byId('notice') + '.textContent.startsWith("Verification refused.")'), name);
    assert.equal(await evaluate('document.querySelector(".trust-strip") === null'), true);
    assert.equal(await evaluate('document.activeElement.id'), 'notice');
    if (name === 'tampered history') {
      await click('#sample');
      await until(() => evaluate('document.querySelector(".trust-strip")?.textContent.includes("Integrity verified")'), 'restored synthetic sample');
    }
    passes.push(name + ' refused; stale verified UI removed');
  }
  assert.deepEqual(remoteRequests, [], 'No web requests from app page during smoke test');
  assert.deepEqual(errorLog, [], 'No uncaught page exceptions during smoke test');
  passes.push('no attempted web requests or uncaught page exceptions');
  console.log(JSON.stringify({browser:version.Browser, node:process.version, artifact_sha256:sha256(readFileSync(html)),
    canonical_report_digest:fingerprint(sample.expected), passes, limitations:'Local automated smoke only; not a witnessed replay or human accessibility/usability trial.'},null,2));
} catch (error) {
  console.error(error.message);
  console.error('Completed checkpoints: ' + JSON.stringify(passes));
  if (browserLog) console.error(browserLog);
  process.exitCode = 1;
} finally {
  if (ws?.readyState === WebSocket.OPEN) {
    try { await call('Browser.close'); } catch {}
    ws.close();
  }
  if (child && child.exitCode === null) {
    await Promise.race([new Promise(r=>child.once('exit',r)), sleep(2500)]);
    if (child.exitCode === null) child.kill();
  }
  // A generated profile is the only recursive removal; resolve it before removing.
  try {
    const actual = realpathSync(work);
    if (dirname(actual) !== base || !basename(actual).startsWith('predator-browser-')) {
      throw new Error('Unexpected temporary directory; leave unmodified.');
    }
    rmSync(actual, {recursive:true, force:true, maxRetries:3, retryDelay:300});
  } catch (error) { console.error('Temporary browser directory not removed: ' + error.message); }
}
