// SPDX-License-Identifier: MIT
import { parseStrictJson, requireInput } from './strict-json.mjs';

const MAX_FIELD_LENGTH = 2048;
const SEMVER = /^(?:v)?(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const TOTO = 'application/vnd.in-toto+json';
const TOTO_TYPES = ['https://in-toto.io/Statement/v0.1', 'https://in-toto.io/Statement/v1'];
const SIGSTORE = /^(?:application\/vnd\.dev\.sigstore\.bundle\+json;version=0\.[12]|application\/vnd\.dev\.sigstore\.bundle\.v0\.3\+json)$/;

export function object(value, path) {
  requireInput(value !== null && typeof value === 'object' && !Array.isArray(value),
    'Expected object at ' + path + '.');
  return value;
}

function optionalObject(value, path) {
  return value === undefined ? undefined : object(value, path);
}

function array(value, path) {
  requireInput(Array.isArray(value), 'Expected array at ' + path + '.');
  return value;
}

function field(value, path, allowEmpty = false) {
  requireInput(typeof value === 'string' && (allowEmpty || value.trim().length > 0)
    && value.length <= MAX_FIELD_LENGTH && !/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/u.test(value),
  'Invalid string at ' + path + '.');
  return value;
}

function optionalField(value, path) {
  return value === undefined ? undefined : field(value, path, true);
}

function integer(value, path, min = 0, max = Number.MAX_SAFE_INTEGER) {
  requireInput(Number.isSafeInteger(value) && value >= min && value <= max,
    'Invalid integer at ' + path + '.');
  return value;
}

function optionalInteger(value, path, min) {
  return value === undefined ? undefined : integer(value, path, min);
}

function toolVersion(value, path, majors) {
  const version = field(value, path);
  requireInput(SEMVER.test(version) && majors.includes(Number.parseInt(version.replace(/^v/, ''), 10)),
    'Unsupported producer version at ' + path + '.');
  return version;
}

function each(document, name, base, visit, { optional = false, nullable = false } = {}) {
  const value = document[name];
  if ((value === undefined && optional) || (value === null && nullable)) return;
  const parent = base + '/' + name;
  for (const [index, row] of array(value, parent).entries()) {
    const pointer = parent + '/' + index;
    visit(object(row, pointer), pointer);
  }
}

function sarif(root, add) {
  requireInput(root.version === '2.1.0', 'SARIF version 2.1.0 is required.');
  each(root, 'runs', '', (run, runPath) => {
    const driver = object(object(run.tool, runPath + '/tool').driver, runPath + '/tool/driver');
    const producer = field(driver.name, runPath + '/tool/driver/name');
    each(run, 'results', runPath, (result, path) => {
      const rule = optionalObject(result.rule, path + '/rule');
      const directRule = result.ruleId === undefined ? undefined : field(result.ruleId, path + '/ruleId');
      const nestedRule = rule?.id === undefined ? undefined : field(rule.id, path + '/rule/id');
      requireInput(directRule === undefined || nestedRule === undefined || directRule === nestedRule,
        'Conflicting SARIF result rule identifiers.');
      let ruleId = directRule ?? nestedRule;
      if (ruleId === undefined && result.ruleIndex !== undefined && result.ruleIndex !== -1) {
        const rules = array(driver.rules, runPath + '/tool/driver/rules');
        const index = integer(result.ruleIndex, path + '/ruleIndex', 0, rules.length - 1);
        ruleId = object(rules[index], runPath + '/tool/driver/rules/' + index).id;
      }
      const id = ruleId === undefined ? null : field(ruleId, path + '/ruleId');
      let location;
      if (result.locations !== undefined) {
        const locations = array(result.locations, path + '/locations');
        if (locations.length > 0) location = object(locations[0], path + '/locations/0');
      }
      const physical = optionalObject(location?.physicalLocation, path + '/locations/0/physicalLocation');
      let artifact = optionalObject(physical?.artifactLocation, path + '/locations/0/physicalLocation/artifactLocation');
      if (artifact?.uri === undefined && artifact?.index !== undefined && artifact.index !== -1) {
        const artifacts = array(run.artifacts, runPath + '/artifacts');
        const index = integer(artifact.index, path + '/locations/0/physicalLocation/artifactLocation/index',
          0, artifacts.length - 1);
        artifact = optionalObject(object(artifacts[index], runPath + '/artifacts/' + index).location,
          runPath + '/artifacts/' + index + '/location');
      }
      const region = optionalObject(physical?.region, path + '/locations/0/physicalLocation/region');
      add('finding', id, optionalField(artifact?.uri, path + '/locations/0/physicalLocation/artifactLocation/uri'),
        {
          producer,
          uri_base_id: optionalField(artifact?.uriBaseId, path + '/locations/0/physicalLocation/artifactLocation/uriBaseId'),
          line: optionalInteger(region?.startLine, path + '/locations/0/physicalLocation/region/startLine', 1),
          column: optionalInteger(region?.startColumn, path + '/locations/0/physicalLocation/region/startColumn', 1),
          severity: optionalField(result.level, path + '/level'),
          result_kind: optionalField(result.kind, path + '/kind'),
          baseline_state: optionalField(result.baselineState, path + '/baselineState'),
          suppressions: result.suppressions === undefined ? undefined :
            array(result.suppressions, path + '/suppressions').length,
        }, result, path);
    }, { optional: true });
  });
  return root.version;
}

function cyclonedx(root, add) {
  requireInput(root.bomFormat === 'CycloneDX' && ['1.4', '1.5', '1.6', '1.7'].includes(root.specVersion),
    'CycloneDX JSON version 1.4, 1.5, 1.6, or 1.7 is required.');
  function component(row, path) {
    const name = field(row.name, path + '/name');
    const purl = optionalField(row.purl, path + '/purl');
    add('component', purl || name, purl || undefined, {
      name,
      type: field(row.type, path + '/type'),
      version: optionalField(row.version, path + '/version'),
      group: optionalField(row.group, path + '/group'),
      reference: optionalField(row['bom-ref'], path + '/bom-ref'),
    }, row, path, 'children-omitted');
    each(row, 'components', path, component, { optional: true });
  }
  const metadata = optionalObject(root.metadata, '/metadata');
  if (metadata?.component !== undefined) component(object(metadata.component, '/metadata/component'), '/metadata/component');
  each(root, 'components', '', component, { optional: true });
  each(root, 'vulnerabilities', '', (row, path) => {
    const affected = [];
    each(row, 'affects', path, (entry, entryPath) => {
      requireInput(affected.length < 1024, 'CycloneDX affected component limit exceeded.');
      affected.push(field(entry.ref, entryPath + '/ref'));
    }, { optional: true });
    const origin = optionalObject(row.source, path + '/source');
    const state = optionalObject(row.analysis, path + '/analysis');
    add('finding', row.id === undefined ? null : field(row.id, path + '/id'), null, {
      namespace: optionalField(origin?.name, path + '/source/name'),
      status: optionalField(state?.state, path + '/analysis/state'),
      affected: [...new Set(affected)].sort(),
    }, row, path);
  }, { optional: true });
  return root.specVersion;
}

function spdx(root, add) {
  requireInput(['SPDX-2.2', 'SPDX-2.3'].includes(root.spdxVersion) && root.SPDXID === 'SPDXRef-DOCUMENT'
    && root.dataLicense === 'CC0-1.0', 'SPDX 2.2 or 2.3 JSON document is required.');
  field(root.name, '/name');
  field(root.documentNamespace, '/documentNamespace');
  const seen = new Set();
  each(root, 'packages', '', (row, path) => {
    const id = field(row.SPDXID, path + '/SPDXID');
    requireInput(/^SPDXRef-[A-Za-z0-9.-]+$/.test(id) && id !== root.SPDXID && !seen.has(id),
      'Invalid or duplicate SPDX package identifier.');
    seen.add(id);
    let purl;
    each(row, 'externalRefs', path, (reference, pointer) => {
      if (reference.referenceType === 'purl') {
        const value = field(reference.referenceLocator, pointer + '/referenceLocator');
        requireInput(purl === undefined || purl === value, 'Conflicting SPDX package URLs.');
        purl = value;
      }
    }, { optional: true });
    add('component', id, purl, {
      name: field(row.name, path + '/name'),
      version: optionalField(row.versionInfo, path + '/versionInfo'),
      license_declared: optionalField(row.licenseDeclared, path + '/licenseDeclared'),
    }, row, path);
  }, { optional: true });
  return root.spdxVersion;
}

function trivy(root, add) {
  requireInput(root.SchemaVersion === 2, 'Trivy report schema version 2 is required.');
  const artifact = optionalField(root.ArtifactName, '/ArtifactName');
  const artifactType = optionalField(root.ArtifactType, '/ArtifactType');
  requireInput(root.Results !== undefined || Boolean(artifact && artifactType), 'Expected Trivy report results or artifact metadata.');
  each(root, 'Results', '', (result, parent) => {
    const scope = field(result.Target, parent + '/Target');
    const target_type = optionalField(result.Type, parent + '/Type');
    const sections = [
      ['Vulnerabilities', 'VulnerabilityID', 'vulnerability'],
      ['Misconfigurations', 'ID', 'misconfiguration'],
      ['Secrets', 'RuleID', 'secret'],
      ['Licenses', 'Name', 'license'],
    ];
    for (const [section, identifier, category] of sections) {
      each(result, section, parent, (row, path) => {
        add('finding', field(row[identifier], path + '/' + identifier), scope, {
          artifact,
          target_type,
          category,
          severity: optionalField(row.Severity, path + '/Severity'),
          status: optionalField(row.Status, path + '/Status'),
          package: optionalField(row.PkgName, path + '/PkgName'),
          version: optionalField(row.InstalledVersion, path + '/InstalledVersion'),
          line: optionalInteger(row.StartLine, path + '/StartLine', 1),
        }, row, path);
      }, { optional: true, nullable: true });
    }
  }, { optional: true, nullable: true });
  return '2';
}

function grype(root, add) {
  const descriptor = object(root.descriptor, '/descriptor');
  requireInput(descriptor.name === 'grype', 'Expected a Grype report descriptor.');
  const version = toolVersion(descriptor.version, '/descriptor/version', [0]);
  for (const section of ['matches', 'ignoredMatches']) {
    each(root, section, '', (row, path) => {
      const vulnerability = object(row.vulnerability, path + '/vulnerability');
      const artifact = object(row.artifact, path + '/artifact');
      const packageName = field(artifact.name, path + '/artifact/name');
      const scope = optionalField(artifact.purl, path + '/artifact/purl') || packageName;
      add('finding', field(vulnerability.id, path + '/vulnerability/id'), scope, {
        status: section === 'matches' ? 'reported' : 'ignored',
        namespace: optionalField(vulnerability.namespace, path + '/vulnerability/namespace'),
        severity: optionalField(vulnerability.severity, path + '/vulnerability/severity'),
        package: packageName,
        version: optionalField(artifact.version, path + '/artifact/version'),
        type: optionalField(artifact.type, path + '/artifact/type'),
      }, row, path);
    }, { optional: section !== 'matches', nullable: true });
  }
  return version;
}

function semgrep(root, add) {
  const version = toolVersion(root.version, '/version', [1]);
  array(root.errors, '/errors');
  object(root.paths, '/paths');
  each(root, 'results', '', (row, path) => {
    const start = object(row.start, path + '/start');
    const extra = object(row.extra, path + '/extra');
    requireInput(extra.is_ignored === undefined || typeof extra.is_ignored === 'boolean',
      'Invalid ignore flag at ' + path + '/extra/is_ignored.');
    add('finding', field(row.check_id, path + '/check_id'), field(row.path, path + '/path'), {
      line: integer(start.line, path + '/start/line', 1),
      column: integer(start.col, path + '/start/col', 1),
      severity: optionalField(extra.severity, path + '/extra/severity'),
      ignored: extra.is_ignored,
    }, row, path);
  });
  return version;
}

function scorecard(root, add) {
  const repo = object(root.repo, '/repo');
  const scope = field(repo.name, '/repo/name');
  const engine = object(root.scorecard, '/scorecard');
  const version = toolVersion(engine.version, '/scorecard/version', [4, 5]);
  requireInput(typeof root.score === 'number' && (root.score === -1 || (root.score >= 0 && root.score <= 10)), 'Invalid Scorecard aggregate score.');
  each(root, 'checks', '', (row, path) => {
    add('check', field(row.name, path + '/name'), scope, {
      score: integer(row.score, path + '/score', -1, 10),
    }, row, path);
  });
  return version;
}

function decodeBase64(value, path, maxBytes) {
  requireInput(typeof value === 'string' && value.length > 0 && value.length <= Math.ceil(maxBytes / 3) * 4
    && /^[A-Za-z0-9+/]+={0,2}$/.test(value), 'Invalid base64 at ' + path + '.');
  const decoded = Buffer.from(value, 'base64');
  const canonical = decoded.toString('base64');
  requireInput(decoded.byteLength <= maxBytes && (value === canonical || value === canonical.replace(/=+$/, '')),
    'Invalid base64 at ' + path + '.');
  return decoded;
}

function statement(root, add, path, digestBasis) {
  requireInput(TOTO_TYPES.includes(root._type), 'Unsupported in-toto Statement version.');
  const predicate_type = field(root.predicateType, path + '/predicateType');
  optionalObject(root.predicate, path + '/predicate');
  each(root, 'subject', path, (row, pointer) => {
    const hashes = object(row.digest, pointer + '/digest');
    const digestEntries = Object.entries(hashes);
    requireInput(digestEntries.length > 0 && digestEntries.length <= 32, 'Invalid in-toto subject digest count.');
    for (const [type, value] of digestEntries) {
      requireInput(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(type) &&
        typeof value === 'string' && /^[0-9a-f]{2,256}$/i.test(value) && value.length % 2 === 0 &&
        (type !== 'sha256' || value.length === 64) &&
        (type !== 'sha512' || value.length === 128), 'Invalid in-toto subject digest.');
    }
    const name = optionalField(row.name, pointer + '/name');
    add('subject', name || null, name, { predicate_type, digests: hashes }, row, pointer, digestBasis);
  });
  return root._type;
}

function envelope(root, add, path, oneSignature = false) {
  requireInput(root.payloadType === TOTO, 'Unsupported DSSE payload type.');
  const signatures = array(root.signatures, path + '/signatures');
  requireInput(signatures.length >= 1 && signatures.length <= 32
    && (!oneSignature || signatures.length === 1), 'Unsupported DSSE signature count.');
  each(root, 'signatures', path, (row, pointer) => {
    const key_id = optionalField(row.keyid, pointer + '/keyid');
    decodeBase64(row.sig, pointer + '/sig', 16 * 1024);
    add('signature', key_id || null, null, { status: 'present_unverified' }, row, pointer);
  });
  const payload = decodeBase64(root.payload, path + '/payload', 4 * 1024 * 1024);
  const parsed = object(parseStrictJson(payload), 'decoded DSSE payload');
  return statement(parsed, add, '', { document: path + '/payload', encoding: 'base64' });
}

function inToto(root, add) {
  return root.payloadType === undefined ? statement(root, add, '') : 'dsse:' + envelope(root, add, '');
}

function sigstore(root, add) {
  requireInput(typeof root.mediaType === 'string' && root.mediaType.length < 80 && SIGSTORE.test(root.mediaType),
    'Unsupported Sigstore Bundle version.');
  object(root.verificationMaterial, '/verificationMaterial');
  const hasEnvelope = root.dsseEnvelope !== undefined;
  const hasMessage = root.messageSignature !== undefined;
  requireInput(hasEnvelope !== hasMessage, 'Exactly one Sigstore Bundle signature payload is required.');
  if (hasEnvelope) {
    envelope(object(root.dsseEnvelope, '/dsseEnvelope'), add, '/dsseEnvelope', true);
  } else {
    const message = object(root.messageSignature, '/messageSignature');
    const digest = optionalObject(message.messageDigest, '/messageSignature/messageDigest');
    let algorithm;
    let digestHex;
    if (digest) {
      algorithm = field(digest.algorithm, '/messageSignature/messageDigest/algorithm');
      const lengths = { SHA2_256: 32, SHA2_384: 48, SHA2_512: 64 };
      requireInput(Object.hasOwn(lengths, algorithm), 'Unsupported Sigstore message digest algorithm.');
      const value = decodeBase64(digest.digest, '/messageSignature/messageDigest/digest', lengths[algorithm]);
      requireInput(value.length === lengths[algorithm], 'Invalid Sigstore message digest length.');
      digestHex = value.toString('hex');
    }
    decodeBase64(message.signature, '/messageSignature/signature', 16 * 1024);
    add('signature', null, null, {
      status: 'present_unverified', algorithm, declared_artifact_digest: digestHex,
    }, message, '/messageSignature');
  }
  return root.mediaType;
}

export const readers = Object.freeze({
  sarif, cyclonedx, spdx, trivy, grype, semgrep, scorecard, 'in-toto': inToto, sigstore,
});
