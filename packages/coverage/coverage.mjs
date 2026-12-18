// SPDX-License-Identifier: MIT
// Portable assessment reviews. No collectors, private formats, network or execution.
import { createHash, verify as verifySignature } from 'node:crypto';
import { canonicalJson, parseStrict, keyFromPem } from '../predator-verify.mjs';

export const SNAPSHOT = 'predator.verify-assessment/v1';
export const HISTORY = 'predator.verify-assessment-history/v1';
export const PINS = 'predator.verify-assessment-pins/v1';
export const REPORT = 'predator.verify-assessment-review/v1';
export const MAX_BYTES = 8 * 1024 * 1024;
export const MAX_SWEEPS = 64;
export const MAX_ROWS = 256;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const ID = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const SIG = /^[0-9a-f]{128}$/;
const ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;
const same = (o, ks) => o !== null && typeof o === 'object' && !Array.isArray(o) &&
  Object.keys(o).length === ks.length && ks.every(k => Object.hasOwn(o, k));
const digest = x => typeof x === 'string' && DIGEST.test(x);
const id = x => typeof x === 'string' && ID.test(x);
const time = x => Number.isSafeInteger(x) && x >= 0 && x < 253402300800000;
const fail = reason => { throw new Error(reason); };
const require = (condition, reason) => { if (!condition) fail(reason); };
export const canonical = value => canonicalJson(value);
export const fingerprint = value => 'sha256:' + createHash('sha256').update(canonical(value), 'ascii').digest('hex');
const rowKey = row => row.check + '/' + row.asset;
const sort = (a, b) => a < b ? -1 : a > b ? 1 : 0;

export function parseInput(text, max = MAX_BYTES) {
  require(typeof text === 'string' && text.length > 0 && Buffer.byteLength(text, 'utf8') <= max,
    'Input is empty or exceeds the format limit.');
  return parseStrict(text);
}

export function checkStatement(s) {
  require(same(s, ['schema','assessment','sequence','previous','at_ms','complete','source_digest','rows']) &&
    s.schema === SNAPSHOT && id(s.assessment) && Number.isSafeInteger(s.sequence) &&
    s.sequence >= 0 && s.sequence < MAX_SWEEPS && (s.previous === null || digest(s.previous)) &&
    time(s.at_ms) && typeof s.complete === 'boolean' && digest(s.source_digest) &&
    Array.isArray(s.rows) && s.rows.length <= MAX_ROWS, 'Invalid assessment statement.');
  const keys = new Set();
  for (const row of s.rows) {
    require(same(row, ['asset','check','answer','context','evidence','observed_ms','expires_ms','cached']) &&
      id(row.asset) && id(row.check) && ['matches','different','unknown'].includes(row.answer) &&
      digest(row.context) && (row.evidence === null || digest(row.evidence)) &&
      time(row.observed_ms) && row.observed_ms <= s.at_ms &&
      (row.expires_ms === null || (time(row.expires_ms) && row.expires_ms > row.observed_ms)) &&
      typeof row.cached === 'boolean', 'Invalid observation.');
    require(row.answer === 'unknown' || (row.evidence !== null && row.expires_ms !== null),
      'A determinate observation needs evidence and expiry.');
    require(!keys.has(rowKey(row)), 'Duplicate check/asset observation.');
    keys.add(rowKey(row));
  }
  return s;
}

export function checkPins(p) {
  require(same(p, ['schema','assessment','key','head','baseline','cutoff_ms']) && p.schema === PINS &&
    id(p.assessment) && digest(p.key) && digest(p.head) &&
    (p.baseline === null || digest(p.baseline)) && time(p.cutoff_ms), 'Invalid site pins.');
  return p;
}

// Domain separation prevents a signature for an existing receipt matching this format.
export const signatureMessage = s => Buffer.from(SNAPSHOT + '\0' + canonical(s), 'ascii');
function signatureScalarOK(hex) {
  let n = 0n;
  for (let i = 126; i >= 64; i -= 2) n = n * 256n + BigInt(parseInt(hex.slice(i,i+2),16));
  return n < ORDER;
}

export function verifyCoverage(historyText, pinsText, keyPem) {
  const h = parseInput(historyText);
  const pins = checkPins(parseInput(pinsText, 8192));
  require(typeof keyPem === 'string' && Buffer.byteLength(keyPem) <= 4096, 'Invalid trusted public key.');
  const key = keyFromPem(keyPem);
  require(key.fingerprint === pins.key, 'Trusted key does not match site pins.');
  require(same(h, ['schema','snapshots']) && h.schema === HISTORY &&
    Array.isArray(h.snapshots) && h.snapshots.length > 0 && h.snapshots.length <= MAX_SWEEPS,
    'Invalid assessment history.');
  const statements = [];
  let previous = null;
  let earlier = -1;
  let baseline = null;
  for (const [index, envelope] of h.snapshots.entries()) {
    require(same(envelope, ['alg','statement','signature']) && envelope.alg === 'ed25519' &&
      typeof envelope.signature === 'string' && SIG.test(envelope.signature) && signatureScalarOK(envelope.signature),
      'Invalid assessment envelope.');
    const s = checkStatement(envelope.statement);
    require(s.assessment === pins.assessment && s.sequence === index && s.previous === previous &&
      s.at_ms > earlier && s.at_ms <= pins.cutoff_ms, 'Assessment chain, identity or time mismatch.');
    require(verifySignature(null, signatureMessage(s), key.key, Buffer.from(envelope.signature,'hex')),
      'Assessment signature does not verify.');
    previous = fingerprint(envelope);
    earlier = s.at_ms;
    statements.push(s);
    if (previous === pins.baseline) {
      require(s.complete && s.rows.length > 0, 'Selected baseline must be complete and nonempty.');
      baseline = s;
    }
  }
  require(previous === pins.head, 'Supplied history does not match the separately pinned head.');
  require(pins.baseline === null || baseline !== null, 'Selected baseline is absent.');
  return {...project(statements, baseline, pins), trust:'producer_signature_verified_by_cli'};
}

function status(row, at) {
  if (!row) return 'missing';
  if (row.expires_ms !== null && row.expires_ms <= at) return 'expired';
  if (row.answer === 'unknown') return 'unknown';
  if (row.cached) return 'cached';
  return row.answer;
}

function transition(old, now, prior, latest, expected, cutoff) {
  if (!now) return 'absent';
  if (!latest.complete || (prior && !prior.complete)) return 'incomplete';
  if ((old && old.context !== now.context) || (expected && expected.context !== now.context)) return 'context_changed';
  const current = status(now, cutoff);
  if (['unknown','expired','cached'].includes(current)) return current;
  if (!old) return 'first';
  const before = status(old, prior.at_ms);
  if (['unknown','expired','cached'].includes(before)) return 'previous_' + before;
  if (old.evidence === now.evidence || now.observed_ms <= old.observed_ms) return 'no_new_evidence';
  return ({
    'matches:matches':'still_matching','matches:different':'newly_different',
    'different:matches':'now_matches','different:different':'still_different',
  })[old.answer + ':' + now.answer] ?? 'unknown';
}

function guidance(current, change, membership) {
  if (!current) return ['No result in the latest supplied assessment.','Current condition and reason for omission.',
    'Request a current observation or explicitly review the expected scope.'];
  const s = current.status;
  let fact = {matches:'Reported observation matches its approved context.',different:'Reported observation differs from its approved context.',
    expired:'Evidence expired at the review cutoff.',unknown:'The producer reported an inconclusive observation.',
    cached:'The producer reused an earlier observation.'}[s];
  let gap = 'Current service health and independent confirmation.';
  let ask = {matches:'No further evidence requested for this result.',different:'Ask the owner to review the recorded difference.',
    expired:'Request fresh evidence.',unknown:'Request a complete verified observation.',cached:'Request a new observation.'}[s];
  if (change === 'now_matches') fact = 'A newer observation matches where the earlier observation differed.';
  if (['incomplete','context_changed','previous_unknown','previous_expired','previous_cached','no_new_evidence'].includes(change)) {
    gap = 'A comparable change has not been established. ' + gap;
    ask = change === 'context_changed' ? 'Confirm the approved comparison context.' :
      change === 'incomplete' ? 'Request a completed assessment.' : 'Request new comparable evidence.';
  }
  if (membership === 'additional' && ask.startsWith('No further')) ask = 'Confirm whether this check should enter the expected list.';
  return [fact,gap,ask];
}

// Pure deterministic projection; exported for testing only. It does NOT validate signatures.
export function project(statements, baseline, pins) {
  const latest = statements.at(-1), prior = statements.at(-2) ?? null;
  const map = s => new Map((s?.rows ?? []).map(r => [rowKey(r),r]));
  const old = map(prior), now = map(latest), expected = map(baseline);
  const keys = [...new Set([...expected.keys(),...old.keys(),...now.keys()])].sort(sort);
  const slot = (r,s) => r ? {...r, status:status(r,s === latest ? pins.cutoff_ms : s.at_ms)} : null;
  const rows = keys.map(k => {
    const e = expected.get(k), a = old.get(k), b = now.get(k);
    const membership = !baseline ? null : e ? (b ? 'reported' : 'missing') : (b ? 'additional' : 'previous_only');
    const change = transition(a,b,prior,latest,e,pins.cutoff_ms);
    const current = slot(b,latest);
    const [fact,gap,request] = guidance(current,change,membership);
    const {asset,check} = b ?? a ?? e;
    return {asset,check,membership,change,expected:slot(e,baseline),previous:slot(a,prior),latest:current,fact,gap,request};
  });
  const summary = {reported:now.size,expected:baseline ? expected.size : null,
    expected_reported:baseline ? rows.filter(r => r.membership === 'reported').length : null,
    missing:baseline ? rows.filter(r => r.membership === 'missing').length : null,
    additional:baseline ? rows.filter(r => r.membership === 'additional').length : null,
    no_longer_reported:prior ? [...old.keys()].filter(k => !now.has(k)).length : null};
  return {schema:REPORT,assessment:pins.assessment,head:pins.head,baseline:pins.baseline,
    key:pins.key,pins_digest:fingerprint(pins),cutoff_ms:pins.cutoff_ms,complete:latest.complete,
    latest_sequence:latest.sequence,previous_sequence:prior?.sequence ?? null,summary,rows,
    trust:'not_evaluated',custody:'not_assessed',
    limitation:'The producer attests to these observations. Original evidence, current health, repair and custody are not independently verified.'};
}

export function renderText(report) {
  const s = report.summary;
  return ['Coverage review | ' + report.assessment,
    (report.trust === 'producer_signature_verified_by_cli' ? 'Producer signatures and site pins verified (integrity only).' : 'UNVERIFIED projection.') + ' Custody not assessed.',
    (report.complete ? 'Complete supplied assessment' : 'INCOMPLETE supplied assessment') + ' | cutoff ' + report.cutoff_ms,
    s.reported + ' reported | ' + (s.expected === null ? 'No expected list' :
      s.expected + ' expected | ' + s.expected_reported + ' expected and reported | ' + s.missing + ' missing | ' + s.additional + ' additional'),
    ...report.rows.flatMap(r => ['',r.asset + ' / ' + r.check + ' — ' + r.change + (r.membership ? ' | ' + r.membership : ''),
      'Observed: ' + r.fact,'Unknown: ' + r.gap,'Request: ' + r.request]),'',report.limitation].join('\n');
}

const escape = x => String(x).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);
export function renderHtml(report) {
  const cards = report.rows.map(r => '<article><h2>' + escape(r.asset + ' / ' + r.check) + '</h2><p class="state">' +
    escape([r.change,r.membership].filter(Boolean).join(' · ')) + '</p><dl><dt>Observed</dt><dd>' + escape(r.fact) +
    '</dd><dt>Unknown</dt><dd>' + escape(r.gap) + '</dd><dt>Next step</dt><dd>' + escape(r.request) +
    '</dd></dl><details><summary>Evidence slots</summary><pre>' + escape(canonical({expected:r.expected,previous:r.previous,latest:r.latest})) +
    '</pre></details></article>').join('');
  const s = report.summary;
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">' +
    '<title>Predator Verify — Coverage review</title><style>body{font:16px/1.55 system-ui,sans-serif;background:#111720;color:#e8edf4;margin:0}main{max-width:1000px;margin:auto;padding:28px}h1,h2{line-height:1.2}h2{font-size:1.2rem}article{background:#192330;border:1px solid #344357;padding:16px;margin:12px 0;border-radius:8px}.state{color:#9cd5ff}dt{font-weight:700}dd{margin:0 0 10px}pre,code{white-space:pre-wrap;overflow-wrap:anywhere}summary{cursor:pointer}aside{border-left:4px solid #efbd73;padding-left:14px}small{color:#afbccc}</style></head><body><main>' +
    '<h1>Predator Verify · Coverage</h1><p>' + escape(report.assessment) + ' · ' + (report.complete ? 'Complete supplied assessment' : 'INCOMPLETE assessment') + '</p>' +
    '<aside>Static CLI-generated report. Re-run the CLI with separately held inputs to verify; this HTML file is not an authenticated verifier.</aside>' +
    '<h2>' + escape(s.reported + ' reported · ' + (s.expected === null ? 'No expected list' : s.expected + ' expected · ' + s.missing + ' missing · ' + s.additional + ' additional')) +
    '</h2>' + cards + '<p>' + escape(report.limitation) + '</p><p>Canonical report SHA-256:<br><code>' +
    escape(fingerprint(report)) + '</code></p><small>Aether AI LLC · Offline assessment review</small></main></body></html>';
}
