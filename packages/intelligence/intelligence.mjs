// SPDX-License-Identifier: MIT
import { canonical, checkPins, fingerprint, parseInput, verifyCoverage, MAX_BYTES } from '../coverage/coverage.mjs';
import { summarizeImport } from './imports.mjs';

export const INTELLIGENCE = 'predator.verify-intelligence/v1';
export const MAX_SOURCES = 8;
export const MAX_REPORT_BYTES = 4 * MAX_BYTES;

const keyOf = row => row.asset + '/' + row.check;
const time = value => Number.isSafeInteger(value) && value >= 0 && value < 253402300800000;

function verifiedSource({historyText, pinsText, keyPem}) {
  const review = verifyCoverage(historyText, pinsText, keyPem);
  const pins = checkPins(parseInput(pinsText, 8192));
  // Read the same immutable string only after authenticating the entire chain.
  const timeline = parseInput(historyText).snapshots.map(envelope => ({
    ...envelope.statement,
    envelope_digest: fingerprint(envelope),
  }));
  const baseline = timeline.find(snapshot => snapshot.envelope_digest === pins.baseline) ?? null;
  return {review, pins, timeline, baseline};
}

function evidenceGaps(row, snapshot, cutoff, reused) {
  const gaps = [];
  if (!snapshot.complete) gaps.push('incomplete');
  if (row.expires_ms !== null && row.expires_ms <= cutoff) gaps.push('expired');
  if (row.answer === 'unknown') gaps.push('unknown');
  if (row.cached) gaps.push('cached');
  if (reused) gaps.push('reused');
  return gaps;
}

function collectLineage(timeline) {
  const byKey = new Map();
  for (const snapshot of timeline) {
    snapshot.observations = new Map();
    for (const row of snapshot.rows) {
      const key = keyOf(row);
      if (!byKey.has(key)) byKey.set(key, {entries: [], contexts: new Map()});
      const {entries, contexts} = byKey.get(key);
      if (!contexts.has(row.context)) contexts.set(row.context, {digests: new Map(), newest: null});
      const context = contexts.get(row.context);
      const priorDigest = context.digests.get(row.evidence);
      const nonIncreasing = context.newest && context.newest.observed_ms >= row.observed_ms;
      const related = priorDigest ?? (nonIncreasing ? context.newest : null);
      const entry = {
        sequence: snapshot.sequence, envelope_digest: snapshot.envelope_digest,
        context: row.context, evidence: row.evidence, answer: row.answer,
        observed_ms: row.observed_ms, expires_ms: row.expires_ms, cached: row.cached,
        reused_from_sequence: related?.sequence ?? null,
        gaps_at_snapshot: evidenceGaps(row, snapshot, snapshot.at_ms, Boolean(related)),
      };
      if (row.evidence !== null && !priorDigest) context.digests.set(row.evidence, entry);
      if (row.evidence !== null && (!context.newest || row.observed_ms > context.newest.observed_ms)) {
        context.newest = entry;
      }
      entries.push(entry);
      snapshot.observations.set(key, entry);
    }
  }
  return byKey;
}

function currentGaps(entry, latest, expected, cutoff) {
  if (!entry) return latest.complete ? ['missing'] : ['missing', 'incomplete'];
  const gaps = evidenceGaps(entry, latest, cutoff, entry.reused_from_sequence !== null);
  if (expected && expected.context !== entry.context) gaps.push('context_changed');
  return gaps;
}

function compareRows(reference, latest, baseline, cutoff) {
  if (!reference || reference === latest) return null;
  const counts = {
    reference_reported_differences: 0, current_reported_differences_in_reference_scope: 0,
    reference_available_differences: 0, current_available_differences_in_reference_scope: 0,
    lost_reporting: 0, lost_comparable_coverage: 0, comparable_new_matches: 0, comparable_new_differences: 0,
  };
  const losses = [];
  for (const [key, earlier] of reference.observations) {
    const current = latest.observations.get(key);
    const expected = baseline?.observations.get(key);
    const earlierAvailable = earlier.gaps_at_snapshot.length === 0 && (!expected || earlier.context === expected.context);
    const gaps = currentGaps(current, latest, expected ?? earlier, cutoff);
    if (current && current.context !== earlier.context && !gaps.includes('context_changed')) gaps.push('context_changed');
    if (earlier.answer === 'different') counts.reference_reported_differences++;
    if (current?.answer === 'different') counts.current_reported_differences_in_reference_scope++;
    if (earlierAvailable && earlier.answer === 'different') counts.reference_available_differences++;
    if (current?.answer === 'different' && gaps.length === 0) counts.current_available_differences_in_reference_scope++;
    if (!current) counts.lost_reporting++;
    if (earlierAvailable && gaps.length > 0) counts.lost_comparable_coverage++;
    if (!current || earlierAvailable && gaps.length > 0) losses.push({key, gaps, earlier_answer: earlier.answer});
    if (earlierAvailable && gaps.length === 0 && current.observed_ms > earlier.observed_ms && current.evidence !== earlier.evidence) {
      if (earlier.answer === 'different' && current.answer === 'matches') counts.comparable_new_matches++;
      if (earlier.answer === 'matches' && current.answer === 'different') counts.comparable_new_differences++;
    }
  }
  losses.sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
  const fewerReported = counts.current_reported_differences_in_reference_scope < counts.reference_reported_differences;
  const fewerAvailable = counts.current_available_differences_in_reference_scope < counts.reference_available_differences;
  const coverageLost = counts.lost_reporting > 0 || counts.lost_comparable_coverage > 0;
  return {
    reference_sequence: reference.sequence, ...counts,
    fewer_reported_differences: fewerReported, fewer_available_differences: fewerAvailable,
    coverage_regression: coverageLost,
    decline_with_coverage_loss: coverageLost && (fewerReported || fewerAvailable),
    losses,
  };
}

const evidenceRequests = {
  missing: 'Request an observation for the omitted check.',
  incomplete: 'Request a complete assessment.',
  expired: 'Request evidence valid at the review cutoff.',
  unknown: 'Request a determinate observation with supporting evidence.',
  cached: 'Request an uncached observation.',
  reused: 'Request a newer observation with a distinct evidence digest.',
  context_changed: 'Confirm the approved context before comparing results.',
};

function summarizeSource({review, pins, timeline, baseline}, cutoff) {
  const lineage = collectLineage(timeline);
  const latest = timeline.at(-1);
  const previous = timeline.at(-2) ?? null;
  const rows = [...lineage.keys()].sort().map(key => {
    const [asset, check] = key.split('/');
    const {entries} = lineage.get(key);
    const current = latest.observations.get(key) ?? null;
    const expected = baseline?.observations.get(key);
    const last = entries.at(-1);
    const earlier = current ? entries.at(-2) : last;
    const gaps = currentGaps(current, latest, expected ?? earlier, cutoff);
    const membership = baseline ? (expected ? (current ? 'expected_reported' : 'expected_missing') :
      (current ? 'additional' : 'historical_only')) : 'baseline_unset';
    const missing_sweeps = current ? 0 : latest.sequence - last.sequence;
    const requests = gaps.map(gap => evidenceRequests[gap]);
    if (membership === 'additional') requests.push('Review whether this check belongs in the expected scope.');
    return {
      asset, check, membership, latest: current, last_reported_sequence: last.sequence,
      missing_sweeps, gaps, requests, lineage: entries,
    };
  });
  return {
    trust: review.trust, assessment: review.assessment, key: review.key, head: review.head,
    baseline: review.baseline, pins_digest: review.pins_digest, coverage_review_digest: fingerprint(review),
    expected: baseline?.rows.length ?? null,
    expected_reported: baseline ? rows.filter(row => row.membership === 'expected_reported').length : null,
    expected_missing: baseline ? rows.filter(row => row.membership === 'expected_missing').length : null,
    additional: baseline ? rows.filter(row => row.membership === 'additional').length : null,
    complete: latest.complete,
    timeline: timeline.map(({sequence, previous, envelope_digest, at_ms, complete, source_digest}) => ({
      sequence, previous, envelope_digest, at_ms, complete, source_digest,
    })),
    versus_baseline: compareRows(baseline, latest, baseline, cutoff),
    versus_previous: compareRows(previous, latest, baseline, cutoff),
    rows,
  };
}

function compareSources(sources) {
  const grouped = new Map();
  for (const source of sources) {
    for (const row of source.rows) {
      if (!row.latest || row.latest.answer === 'unknown') continue;
      const key = source.assessment + '/' + keyOf(row);
      if (!grouped.has(key)) grouped.set(key, []);
      grouped.get(key).push({
        key: source.key, head: source.head, source_digest: source.timeline.at(-1).source_digest,
        answer: row.latest.answer, context: row.latest.context, observed_ms: row.latest.observed_ms,
        evidence: row.latest.evidence, gaps: row.gaps,
      });
    }
  }
  const pairs = [];
  for (const [key, observations] of grouped) {
    const [assessment, asset, check] = key.split('/');
    for (let index = 0; index < observations.length; index++) {
      const left = observations[index];
      for (const right of observations.slice(index + 1)) {
        if (left.answer === right.answer) continue;
        const reasons = [];
        if (left.context !== right.context) reasons.push('different_context');
        if (left.observed_ms !== right.observed_ms) reasons.push('different_observation_time');
        if (left.gaps.length || right.gaps.length) reasons.push('unavailable_evidence');
        if (left.key === right.key || left.source_digest === right.source_digest || left.evidence === right.evidence) {
          reasons.push('common_lineage');
        }
        pairs.push({assessment, asset, check, status: reasons.length ? 'comparison_declined' :
          'opposing_separately_pinned_assertions', reasons, observations: [left, right]});
      }
    }
  }
  return pairs;
}

/** Verify signed inputs before analyzing. Adapter documents retain unsigned, external trust. */
export function analyze({histories = [], adapters = [], cutoff_ms} = {}) {
  if (!Array.isArray(histories) || !Array.isArray(adapters) ||
      histories.length + adapters.length === 0 || histories.length + adapters.length > MAX_SOURCES) {
    throw new Error('Supply one to eight evidence sources.');
  }
  const verified = histories.map(verifiedSource);
  const cutoff = cutoff_ms ?? verified[0]?.pins.cutoff_ms ?? null;
  if ((cutoff !== null && !time(cutoff)) || verified.some(source => source.pins.cutoff_ms !== cutoff)) {
    throw new Error('Signed histories require the same explicitly pinned cutoff.');
  }
  const seen = new Set();
  const sources = verified.map(source => {
    if (seen.has(source.pins.head)) throw new Error('Duplicate signed head.');
    seen.add(source.pins.head);
    return summarizeSource(source, cutoff);
  }).sort((a, b) => a.head < b.head ? -1 : a.head > b.head ? 1 : 0);
  const imports = adapters.map(summarizeImport).sort((a, b) =>
    a.import_digest < b.import_digest ? -1 : a.import_digest > b.import_digest ? 1 : 0);
  if (new Set(imports.map(source => source.import_digest)).size !== imports.length) throw new Error('Duplicate adapter document.');
  const report = {
    schema: INTELLIGENCE, cutoff_ms: cutoff, sources, imports, opposing_reports: compareSources(sources),
    limitation: 'Signed histories record producer assertions. Unsigned imports record external reports. Signatures, digests and apparent disagreement cannot establish collection independence, current health, repair or custody.',
  };
  if (Buffer.byteLength(canonical(report), 'utf8') > MAX_REPORT_BYTES) throw new Error('Intelligence report exceeds the output byte limit.');
  return report;
}
