// SPDX-License-Identifier: MIT
const views = [
  ['Overview', '◈'], ['Findings', '≡'], ['Compare', '⇄'], ['Coverage', '⊞'],
  ['Timeline', '◷'], ['Evidence', '◇'], ['Trust', '✓'], ['Reports', '↓'],
];
const byId = id => document.getElementById(id);
const nav = byId('navigation');
const view = byId('view');
const importPanel = byId('import-panel');
const form = byId('import-form');
const titles = {
  Findings: 'Read the observed fact, unknown condition, and next request for each check.',
  Compare: 'Compare the prior and latest observations at the pinned review cutoff.',
  Coverage: 'See which checks from the recipient-selected baseline appear in this assessment.',
  Timeline: 'Review each supplied assessment in its verified chain order.',
  Evidence: 'Inspect the digests and timestamps cited in the signed observations.',
  Trust: 'Review the key, recipient pins, and verification limits.',
  Reports: 'Download the deterministic assessment review and its checksum.',
};
let active = 'Overview';
let session = null;
let busy = false;
let search = '';
const PAGE_SIZE = 40;

function element(tag, content, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (content !== undefined) node.textContent = String(content);
  return node;
}
function group(tag, className, ...children) {
  const node = element(tag, undefined, className);
  node.append(...children);
  return node;
}
function button(label, action, variant = '') {
  const node = element('button', label, 'button ' + variant);
  node.type = 'button';
  node.addEventListener('click', action);
  return node;
}
function tag(label, tone = '') {
  return element('span', label, 'tag ' + tone);
}
const labels = {
  absent: 'Absent from latest', cached: 'Cached', incomplete: 'Incomplete comparison',
  expired: 'Expired', different: 'Differs', matches: 'Matches', unknown: 'Inconclusive',
  context_changed: 'Context changed', first: 'First observation', now_matches: 'Now matches',
  newly_different: 'Newly differs', still_matching: 'Still matches', still_different: 'Still differs',
  no_new_evidence: 'No new evidence', previous_unknown: 'Prior inconclusive',
  previous_expired: 'Prior expired', previous_cached: 'Prior cached', reported: 'Expected and reported',
  missing: 'Expected but missing', additional: 'Additional', previous_only: 'Prior assessment only',
};
const describe = value => labels[value] ?? '—';
const signal = value => ['now_matches', 'matches', 'reported', 'still_matching'].includes(value) ? '' :
  ['additional', 'first', 'previous_only'].includes(value) ? 'neutral' : 'warn';
const date = value => value === null ? '—' : new Date(value).toISOString();
const statusTag = value => tag(describe(value), signal(value));
const rowTitle = row => row.asset + ' / ' + row.check;
const blank = message => element('p', message, 'blank');

function heading(title, subtitle, assessment) {
  const h1 = element('h1', title);
  h1.id = 'view-title';
  h1.tabIndex = -1;
  const main = group('div', 'hero-main');
  if (assessment) main.append(element('div', assessment, 'eyebrow'));
  main.append(h1, element('p', subtitle));
  const result = group('div', 'hero', main);
  if (session) result.append(tag(session.synthetic ? 'Synthetic example' : 'Local import', 'neutral'));
  return result;
}
function dataList(pairs, className = 'data-list') {
  return group('dl', className, ...pairs.map(([label, value, mono]) =>
    group('div', '', element('dt', label), element('dd', value, mono ? 'mono' : ''))));
}
function titleBar(title, action) {
  const node = group('div', 'section-heading', element('h2', title));
  if (action) node.append(action);
  return node;
}
function metrics(report) {
  const s = report.summary;
  const pairs = [['Reported', s.reported], ['Expected', s.expected], ['Missing', s.missing],
    ['Additional', s.additional]];
  return group('div', 'metrics', ...pairs.map(([label, value]) =>
    group('div', label === 'Missing' && value ? 'metric warn' : 'metric',
      element('span', label), element('strong', value ?? '—'))));
}
function finding(row) {
  return group('article', row.latest ? 'card' : 'card priority',
    group('div', 'card-header', group('div', '', element('h3', row.asset), element('p', row.check)),
      statusTag(row.change)),
    dataList([['Observed fact', row.fact], ['Unknown condition', row.gap], ['Next request', row.request]], 'fact-grid'));
}
// Ordering is a review convenience, not an independent severity or remediation judgment.
function reviewPriority(row) {
  if (row.membership === 'missing') return 0;
  if (!row.latest) return 1;
  if (row.latest.status === 'different') return 2;
  if (['incomplete', 'context_changed'].includes(row.change)) return 3;
  if (['expired', 'cached', 'unknown'].includes(row.latest.status)) return 4;
  if (['no_new_evidence', 'previous_expired', 'previous_cached', 'previous_unknown'].includes(row.change)) return 5;
  if (row.membership === 'additional') return 6;
  return 7;
}
function integrityStrip() {
  return group('div', 'trust-strip',
    group('div', '', element('strong', 'Integrity verified'), tag('Custody not assessed', 'dark')),
    element('p', 'Producer signatures, chain links and supplied pins matched. Original evidence and repair are not independently verified.'));
}
function overview({report}) {
  const rows = [...report.rows].sort((a, b) => reviewPriority(a) - reviewPriority(b));
  const banner = integrityStrip();
  const highlights = group('div', 'card-list', ...rows.slice(0, 3).map(finding));
  return [
    heading(report.assessment, (report.complete ? 'Complete' : 'Incomplete') + ' supplied assessment · Review cutoff ' +
      date(report.cutoff_ms), 'Assessment overview'), banner, metrics(report),
    titleBar('Review priorities', button('View all findings', () => navigate('Findings'))),
    element('p', 'Missing, differing and non-current evidence appears first. This order is not a security severity rating.', 'results'),
    rows.length ? highlights : blank('This assessment contains no check or asset pairs.'),
    element('p', report.limitation, 'footer-note'),
  ];
}
function table(columns, rows, caption) {
  const labels = columns.map(label => {
    const node = element('th', label);
    node.scope = 'col';
    return node;
  });
  const body = rows.map(([name, ...cells]) => {
    const header = element('th', name);
    header.scope = 'row';
    return group('tr', '', header, ...cells.map(value => group('td', '', value)));
  });
  const frame = group('div', 'table-frame', group('table', '',
    group('thead', '', group('tr', '', ...labels)), group('tbody', '', ...body)));
  frame.tabIndex = 0;
  frame.setAttribute('role', 'region');
  frame.setAttribute('aria-label', caption);
  return frame;
}
function filtered(report, field, caption, display) {
  const input = element('input');
  input.type = 'search';
  input.placeholder = 'Search check or asset';
  input.value = search;
  const select = element('select');
  select.append(element('option', caption));
  for (const value of [...new Set(report.rows.map(row => row[field]))].filter(Boolean).sort()) {
    const option = element('option', describe(value));
    option.value = value;
    select.append(option);
  }
  select.firstChild.value = '';
  const results = element('div', undefined, 'results');
  results.setAttribute('role', 'status');
  results.setAttribute('aria-atomic', 'true');
  const list = element('div');
  const reset = button('Clear filters', () => {
    input.value = '';
    select.value = '';
    page = 0;
    refresh();
    input.focus();
  });
  let page = 0;
  const previous = button('Previous page', () => { page--; refresh(); if (previous.disabled) next.focus(); });
  const next = button('Next page', () => { page++; refresh(); if (next.disabled) previous.focus(); });
  const pager = group('div', 'pager', previous, next);
  pager.setAttribute('role', 'group');
  pager.setAttribute('aria-label', 'Result pages');
  function refresh() {
    search = input.value;
    const query = search.trim().toLowerCase();
    const rows = report.rows.filter(row => rowTitle(row).toLowerCase().includes(query) &&
      (!select.value || select.value === row[field]));
    const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
    page = Math.min(Math.max(0, page), pages - 1);
    const start = page * PAGE_SIZE;
    const visible = rows.slice(start, start + PAGE_SIZE);
    results.textContent = rows.length
      ? 'Showing ' + (start + 1) + '–' + (start + visible.length) + ' of ' + rows.length + ' matching pairs (' + report.rows.length + ' total). Page ' + (page + 1) + ' of ' + pages + '.'
      : 'Showing 0 of ' + report.rows.length + ' check and asset pairs.';
    previous.disabled = page === 0;
    next.disabled = page === pages - 1;
    pager.hidden = pages < 2;
    list.replaceChildren(rows.length ? display(visible) : blank('No checks match these filters.'));
  }
  function resetPage() { page = 0; refresh(); }
  input.addEventListener('input', resetPage);
  select.addEventListener('change', resetPage);
  refresh();
  return [group('div', 'controls', group('label', '', 'Find checks', input),
    group('label', '', 'Filter', select), reset), results, pager, list];
}
function details(label, ...children) {
  return group('details', 'detail', element('summary', label), ...children);
}
function evidenceSlot(label, observation) {
  if (!observation) return details(label + ' · No observation', element('p', 'No observation in this slot.', 'muted'));
  return details(label + ' · ' + describe(observation.status), dataList([
    ['Evidence SHA-256', observation.evidence ?? 'No evidence digest supplied', Boolean(observation.evidence)],
    ['Context SHA-256', observation.context, true], ['Observed', date(observation.observed_ms)],
    ['Expires', date(observation.expires_ms)], ['Producer marked as cached', observation.cached ? 'Yes' : 'No'],
  ]));
}
const slotState = observation => observation ? statusTag(observation.status) : tag('No observation', 'neutral');
const screens = {
  Findings: ({report}) => filtered(report, 'change', 'All changes', rows => group('div', 'card-list', ...rows.map(finding))),
  Compare: ({report}) => [
    element('p', report.previous_sequence === null ? 'This history has no previous assessment.' :
      'Previous sequence ' + report.previous_sequence + ' · Latest sequence ' + report.latest_sequence, 'results'),
    ...filtered(report, 'change', 'All changes', rows => table(['Check and asset', 'Previous', 'Latest', 'Change'],
      rows.map(row => [rowTitle(row), slotState(row.previous), slotState(row.latest), statusTag(row.change)]),
      'Previous and latest observations')),
  ],
  Coverage: ({report}) => [
    ...(report.baseline === null ? [blank('No baseline was selected in the supplied site pins.')] : [metrics(report)]),
    ...filtered(report, 'membership', 'All coverage states', rows => table(['Check and asset', 'Baseline', 'Latest', 'Coverage'],
      rows.map(row => [rowTitle(row), slotState(row.expected), slotState(row.latest), statusTag(row.membership)]),
      'Baseline coverage')),
  ],
  Timeline: ({timeline}) => [
    group('ol', 'timeline', ...timeline.map(entry => group('li', '',
      group('article', 'card', group('div', 'card-header', element('h3', 'Sequence ' + entry.sequence),
        tag([entry.head && 'Pinned head', entry.baseline && 'Selected baseline'].filter(Boolean).join(' · ') ||
          (entry.complete ? 'Complete' : 'Incomplete'), entry.complete ? '' : 'warn')),
      element('p', date(entry.at_ms) + ' · ' + entry.count + ' observations · ' + (entry.complete ? 'Complete' : 'Incomplete'), 'muted'),
      details('Assessment digests', dataList([
        ['Signed envelope', entry.digest, true], ['Previous envelope', entry.previous ?? 'First assessment', Boolean(entry.previous)],
        ['Producer source digest', entry.source_digest, true],
      ])))))),
  ],
  Evidence: ({report}) => [
    element('p', 'Digests are signed references. The original evidence is outside this review.', 'results'),
    ...filtered(report, 'change', 'All changes', rows => group('div', 'card-list', ...rows.map(row =>
      group('article', 'card', element('h3', rowTitle(row)), evidenceSlot('Latest', row.latest),
        evidenceSlot('Previous', row.previous), evidenceSlot('Baseline', row.expected))))),
  ],
  Trust: ({report, synthetic}) => [
    group('article', 'card', element('h2', 'Verification result'), dataList([
      ['Integrity', 'Verified locally by browser Web Crypto (Ed25519 and SHA-256)'],
      ['Input source', synthetic ? 'Bundled synthetic history, pins, and key' : 'History, pins, and key selected in separate file controls'],
      ['Custody', 'Not assessed'],
      ['Producer key SHA-256', report.key, true], ['Site pins SHA-256', report.pins_digest, true],
      ['Pinned head', report.head, true], ['Pinned baseline', report.baseline ?? 'No baseline selected', Boolean(report.baseline)],
      ['Pinned cutoff', date(report.cutoff_ms)],
    ]), element('p', report.limitation, 'footer-note')),
  ],
  Reports: ({body, checksum, synthetic}) => [
    group('article', 'card', element('h2', 'Canonical report'),
      element('p', 'The SHA-256 covers the canonical JSON bytes before the final line feed.', 'muted spaced'),
      dataList([['Report SHA-256', checksum, true], ['Source', synthetic ? 'Synthetic example' : 'Local verification']]),
      group('div', 'actions',
        button('Download review JSON', () => download('assessment-review.json', body + '\n', 'application/json'), 'primary'),
        button('Download checksum', () => download('assessment-review.sha256.txt', checksum + '\n', 'text/plain'))),
    ),
  ],
};
function download(name, value, type) {
  const url = URL.createObjectURL(new Blob([value], {type}));
  const anchor = element('a');
  anchor.href = url;
  anchor.download = name;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function render() {
  byId('location').textContent = 'Assessment review / ' + active;
  for (const node of nav.children) {
    if (node.dataset.view === active) node.setAttribute('aria-current', 'page');
    else node.removeAttribute('aria-current');
  }
  view.setAttribute('aria-busy', String(busy));
  byId('clear-review').disabled = busy;
  byId('open-import').disabled = busy;
  if (!session) {
    view.replaceChildren(heading(active, 'Review a signed assessment history offline.'),
      blank(busy ? 'Verifying the assessment, pins, and key…' : 'Import a signed assessment history to use this view.'),
      ...(!busy ? [group('div', 'actions', button('Import history', () => showImport(true), 'primary'),
        button('Open synthetic example', () => openDemo()))] : []));
    return;
  }
  if (active === 'Overview') view.replaceChildren(...overview(session));
  else view.replaceChildren(heading(active, titles[active], session.report.assessment), integrityStrip(), ...screens[active](session));
}
function navigate(name, focus = true) {
  active = name;
  render();
  if (focus) byId('view-title').focus();
}
function notice(text, level) {
  const node = byId('notice');
  node.textContent = text;
  node.className = text ? 'notice ' + level : '';
}
function showImport(show) {
  importPanel.hidden = !show;
  byId('open-import').setAttribute('aria-expanded', String(show));
  (show ? byId('import-title') : byId('open-import')).focus();
}
function clearReview() {
  if (busy) return;
  session = null;
  search = '';
  active = 'Overview';
  form.reset();
  importPanel.hidden = true;
  byId('open-import').setAttribute('aria-expanded', 'false');
  notice('Local review cleared. Previously downloaded files are not deleted.', 'progress');
  render();
  byId('view-title').focus();
}
async function readFile(id, max) {
  const file = byId(id).files[0];
  require(file && file.size > 0 && file.size <= max, 'Each selected file must be nonempty and within its size limit.');
  return decodeUtf8(await file.arrayBuffer());
}
async function openReview(read, synthetic, focus) {
  if (busy) return;
  busy = true;
  for (const id of ['verify-import', 'sample', 'close-import']) byId(id).disabled = true;
  session = null;
  search = '';
  notice('Verifying locally…', 'progress');
  render();
  try {
    const {report, timeline} = await verifyHistory(...await read());
    const body = canonical(report);
    require(utf8.encode(body).length <= MAX_BYTES, 'The resulting review exceeds the report size limit.');
    const checksum = await fingerprint(report);
    session = {report, timeline, body, synthetic, checksum};
    form.reset();
    importPanel.hidden = true;
    byId('open-import').setAttribute('aria-expanded', 'false');
    notice('Integrity verified locally. Custody not assessed.', 'success');
    active = 'Overview';
  } catch (error) {
    session = null;
    notice('Verification refused. ' + error.message, 'error');
    importPanel.hidden = false;
    byId('open-import').setAttribute('aria-expanded', 'true');
  } finally {
    busy = false;
    for (const id of ['verify-import', 'sample', 'close-import']) byId(id).disabled = false;
    render();
    if (focus) (session ? byId('view-title') : byId('notice')).focus();
  }
}
function openDemo(focus = true) {
  return openReview(() => [DEMO.history, DEMO.pins, DEMO.key], true, focus);
}
for (const [name, icon] of views) {
  const node = button(name, () => navigate(name));
  node.className = 'nav-button';
  node.dataset.view = name;
  const glyph = element('span', icon, 'icon');
  glyph.setAttribute('aria-hidden', 'true');
  node.prepend(glyph);
  nav.append(node);
}
byId('open-import').addEventListener('click', () => showImport(true));
byId('close-import').addEventListener('click', () => showImport(false));
byId('clear-review').addEventListener('click', clearReview);
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && !busy && !importPanel.hidden) showImport(false);
});
byId('sample').addEventListener('click', () => openDemo());
form.addEventListener('submit', event => {
  event.preventDefault();
  openReview(() => Promise.all([
    readFile('history-file', MAX_BYTES), readFile('pins-file', 8192), readFile('key-file', 4096),
  ]), false, true);
});
render();
openDemo(false);
