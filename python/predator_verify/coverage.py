"""Independent, offline implementation of the public coverage v1 contract."""
# SPDX-License-Identifier: MIT
import base64
import hashlib
import json
import re
import binascii
from . import ed25519

SNAPSHOT = "predator.verify-assessment/v1"
HISTORY = "predator.verify-assessment-history/v1"
PINS = "predator.verify-assessment-pins/v1"
REPORT = "predator.verify-assessment-review/v1"
MAX_BYTES = 8 * 1024 * 1024
MAX_SWEEPS = 64
MAX_ROWS = 256
MAX_INT = (1 << 53) - 1
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_SIG = re.compile(r"[0-9a-f]{128}\Z")
_PEM = re.compile(r"-----BEGIN PUBLIC KEY-----\r?\n([0-9A-Za-z+/=\r\n]+?)\r?\n-----END PUBLIC KEY-----[\r\n]*\Z")
_PREFIX = bytes.fromhex("302a300506032b6570032100")

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")

def fingerprint(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()

def _same(obj, fields):
    return type(obj) is dict and set(obj) == set(fields.split())

def _digest(x):
    return type(x) is str and _DIGEST.fullmatch(x) is not None

def _id(x):
    return type(x) is str and _ID.fullmatch(x) is not None

def _time(x):
    return type(x) is int and 0 <= x < 253402300800000

def _pairs(items):
    out = {}
    for k, v in items:
        require(k not in out, "Duplicate JSON member")
        out[k] = v
    return out

def _number(raw):
    require(len(raw.lstrip("-")) <= 16, "Unsafe integer")
    n = int(raw)
    require(abs(n) <= MAX_INT, "Unsafe integer")
    return n

def _invalid(_):
    raise ValueError("Noninteger JSON value")

def parse_input(raw, max_size=MAX_BYTES):
    require(type(raw) is bytes and 0 < len(raw) <= max_size, "Input size invalid")
    text = raw.decode("utf-8", errors="strict")
    depth = 0
    quoted = escaped = False
    for ch in text:
        if quoted:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
        elif ch in "[{":
            depth += 1
            require(depth <= 64, "JSON too deep")
        elif ch in "]}":
            depth -= 1
    return json.loads(text, object_pairs_hook=_pairs, parse_int=_number, parse_float=_invalid, parse_constant=_invalid)

def key_from_pem(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 4096, "Invalid key size")
    text = raw.decode("ascii")
    m = _PEM.fullmatch(text)
    require(m is not None, "Expected Ed25519 SPKI PEM")
    enc = m.group(1).replace("\r", "").replace("\n", "")
    try:
        der = base64.b64decode(enc, validate=True)
    except binascii.Error as exc:
        raise ValueError("Invalid PEM") from exc
    require(len(der) == 44 and der.startswith(_PREFIX), "Expected Ed25519 SPKI")
    public = der[12:]
    require(ed25519.is_canonical_point(public) and not ed25519.is_small_order(public), "Invalid Ed25519 point")
    return public, "sha256:" + hashlib.sha256(der).hexdigest()

def check_statement(s):
    require(_same(s, "schema assessment sequence previous at_ms complete source_digest rows") and
            s["schema"] == SNAPSHOT and _id(s["assessment"]) and type(s["sequence"]) is int and
            0 <= s["sequence"] < MAX_SWEEPS and (s["previous"] is None or _digest(s["previous"])) and
            _time(s["at_ms"]) and type(s["complete"]) is bool and _digest(s["source_digest"]) and
            type(s["rows"]) is list and len(s["rows"]) <= MAX_ROWS, "Invalid statement")
    keys = set()
    for r in s["rows"]:
        require(_same(r, "asset check answer context evidence observed_ms expires_ms cached") and
                _id(r["asset"]) and _id(r["check"]) and r["answer"] in ("matches", "different", "unknown") and
                _digest(r["context"]) and (r["evidence"] is None or _digest(r["evidence"])) and
                _time(r["observed_ms"]) and r["observed_ms"] <= s["at_ms"] and
                (r["expires_ms"] is None or (_time(r["expires_ms"]) and r["expires_ms"] > r["observed_ms"])) and
                type(r["cached"]) is bool, "Invalid observation")
        require(r["answer"] == "unknown" or (r["evidence"] is not None and r["expires_ms"] is not None), "Determinate answer needs evidence and expiry")
        k = (r["check"], r["asset"])
        require(k not in keys, "Duplicate observation")
        keys.add(k)
    return s

def check_pins(p):
    require(_same(p, "schema assessment key head baseline cutoff_ms") and p["schema"] == PINS and
            _id(p["assessment"]) and _digest(p["key"]) and _digest(p["head"]) and
            (p["baseline"] is None or _digest(p["baseline"])) and _time(p["cutoff_ms"]), "Invalid site pins")
    return p

def status(row, cutoff):
    if row is None:
        return "missing"
    if row["expires_ms"] is not None and row["expires_ms"] <= cutoff:
        return "expired"
    if row["answer"] == "unknown":
        return "unknown"
    if row["cached"]:
        return "cached"
    return row["answer"]

def transition(old, now, prior, latest, expected, cutoff):
    if now is None:
        return "absent"
    if not latest["complete"] or (prior is not None and not prior["complete"]):
        return "incomplete"
    if ((old is not None and old["context"] != now["context"]) or
            (expected is not None and expected["context"] != now["context"])):
        return "context_changed"
    current = status(now, cutoff)
    if current in ("unknown", "expired", "cached"):
        return current
    if old is None:
        return "first"
    before = status(old, prior["at_ms"])
    if before in ("unknown", "expired", "cached"):
        return "previous_" + before
    if old["evidence"] == now["evidence"] or now["observed_ms"] <= old["observed_ms"]:
        return "no_new_evidence"
    return {("matches","matches"):"still_matching",("matches","different"):"newly_different",
            ("different","matches"):"now_matches",("different","different"):"still_different"}.get((old["answer"], now["answer"]), "unknown")

def guidance(current, change, membership):
    if current is None:
        return ("No result in the latest supplied assessment.", "Current condition and reason for omission.",
                "Request a current observation or explicitly review the expected scope.")
    s = current["status"]
    fact = {"matches":"Reported observation matches its approved context.","different":"Reported observation differs from its approved context.",
            "expired":"Evidence expired at the review cutoff.","unknown":"The producer reported an inconclusive observation.",
            "cached":"The producer reused an earlier observation."}[s]
    gap = "Current service health and independent confirmation."
    ask = {"matches":"No further evidence requested for this result.","different":"Ask the owner to review the recorded difference.",
           "expired":"Request fresh evidence.","unknown":"Request a complete verified observation.","cached":"Request a new observation."}[s]
    if change == "now_matches":
        fact = "A newer observation matches where the earlier observation differed."
    if change in ("incomplete", "context_changed", "previous_unknown", "previous_expired", "previous_cached", "no_new_evidence"):
        gap = "A comparable change has not been established. " + gap
        ask = ("Confirm the approved comparison context." if change == "context_changed" else
               "Request a completed assessment." if change == "incomplete" else "Request new comparable evidence.")
    if membership == "additional" and ask.startswith("No further"):
        ask = "Confirm whether this check should enter the expected list."
    return fact, gap, ask

def project(statements, baseline, pins):
    latest = statements[-1]
    prior = statements[-2] if len(statements) > 1 else None
    def rows(s):
        return {(r["check"], r["asset"]): r for r in s["rows"]} if s else {}
    old, now, expected = rows(prior), rows(latest), rows(baseline)
    def slot(r, s):
        return dict(r, status=status(r, pins["cutoff_ms"] if s is latest else s["at_ms"])) if r is not None else None
    result = []
    for check, asset in sorted(set(old) | set(now) | set(expected), key=lambda k: k[0] + '/' + k[1]):
        k = (check, asset)
        e, a, b = expected.get(k), old.get(k), now.get(k)
        membership = (None if baseline is None else ("reported" if b else "missing") if e else ("additional" if b else "previous_only"))
        change = transition(a, b, prior, latest, e, pins["cutoff_ms"])
        current = slot(b, latest)
        fact, gap, request = guidance(current, change, membership)
        result.append(dict(asset=asset, check=check, membership=membership, change=change,
                           expected=slot(e,baseline), previous=slot(a,prior), latest=current,
                           fact=fact, gap=gap, request=request))
    summary = dict(reported=len(now), expected=len(expected) if baseline is not None else None,
                   expected_reported=sum(r["membership"]=="reported" for r in result) if baseline is not None else None,
                   missing=sum(r["membership"]=="missing" for r in result) if baseline is not None else None,
                   additional=sum(r["membership"]=="additional" for r in result) if baseline is not None else None,
                   no_longer_reported=len(set(old)-set(now)) if prior is not None else None)
    return dict(schema=REPORT, assessment=pins["assessment"], head=pins["head"], baseline=pins["baseline"],
                key=pins["key"], pins_digest=fingerprint(pins), cutoff_ms=pins["cutoff_ms"], complete=latest["complete"],
                latest_sequence=latest["sequence"], previous_sequence=prior["sequence"] if prior is not None else None,
                summary=summary, rows=result, trust="not_evaluated", custody="not_assessed",
                limitation="The producer attests to these observations. Original evidence, current health, repair and custody are not independently verified.")

def verify_coverage(history_raw, pins_raw, key_pem):
    history = parse_input(history_raw)
    pins = check_pins(parse_input(pins_raw, 8192))
    public, key = key_from_pem(key_pem)
    require(key == pins["key"], "Trusted key does not match site pins")
    require(_same(history, "schema snapshots") and history["schema"] == HISTORY and
            type(history["snapshots"]) is list and 0 < len(history["snapshots"]) <= MAX_SWEEPS, "Invalid assessment history")
    statements = []
    previous = baseline = None
    earlier = -1
    for index, envelope in enumerate(history["snapshots"]):
        require(_same(envelope, "alg statement signature") and envelope["alg"] == "ed25519" and
                type(envelope["signature"]) is str and _SIG.fullmatch(envelope["signature"]) is not None, "Invalid envelope")
        signature = bytes.fromhex(envelope["signature"])
        require(ed25519.scalar_below_order(signature[32:]), "Invalid signature scalar")
        s = check_statement(envelope["statement"])
        require(s["assessment"] == pins["assessment"] and s["sequence"] == index and s["previous"] == previous and
                earlier < s["at_ms"] <= pins["cutoff_ms"], "Chain or time mismatch")
        require(ed25519.verify(public, SNAPSHOT.encode("ascii")+b"\0"+canonical(s), signature), "Signature verification failed")
        previous = fingerprint(envelope)
        earlier = s["at_ms"]
        statements.append(s)
        if previous == pins["baseline"]:
            require(s["complete"] and s["rows"], "Baseline must be complete and nonempty")
            baseline = s
    require(previous == pins["head"] and (pins["baseline"] is None or baseline is not None), "Pinned head/baseline mismatch")
    report = project(statements, baseline, pins)
    # Preserve the public v1 wire string for byte-identical CLI replay; the invoking runtime is external metadata.
    report["trust"] = "producer_signature_verified_by_cli"
    return report
