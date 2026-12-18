# Threat model

**Assets:** producer assertion integrity, recipient key/pin custody, historical selection, comparison semantics, local file confidentiality, trustworthy report status and release artifacts.

**Adversaries:** malicious or compromised producers, tampered or truncated histories, substituted key or pins, conflicting data, stale/cached evidence, malformed oversized files, browser content injection and misleading report interpretation.

**Controls:** strict bounded input and schema checks; duplicate refusal; explicit signatures with domain separation; contiguous chain and independently held head; key fingerprint and explicit baseline; fixed cutoff; canonical output; no implicit enrollment; no network needed; escape untrusted display data; keep unsigned imports separate; explicit provenance and custody limitation. HTML output can be altered after export; reproduce from original signed inputs. Treat a signature as the producer's assertion. A compromised authorized signer can still make a false assertion.

**Out of scope:** original private scanner proof, live environment collection, repair, compliance certification, OS/hardware compromise, independent custody established by a single local machine, malicious operator approving their own pins, customer authorization and production clearance. Independent field witness must be real. Resource limits are format-specific; refusal is preferable to silent truncation. Do not use unknown or omitted observations as repair evidence.

Report vulnerabilities privately according to SECURITY.md.
