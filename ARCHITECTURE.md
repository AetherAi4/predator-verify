# Architecture

Predator Verify operates locally on explicitly supplied public evidence. The legacy public Node receipt verifier remains a pinned vendored implementation. Coverage v1 accepts signed assessment snapshots, a public key and separately controlled site pins. It validates bounded strict JSON, key fingerprint, contiguous chain and timestamps, every producer signature, pinned head and recipient-selected baseline. It then produces a deterministic, canonical report with expected, previous and latest observation slots.

```mermaid
flowchart TD
  S["Signed assessment history"] --> V["Strict parse and signature checks"]
  K["Independent key + site pins"] --> V
  V --> P["Deterministic report"]
  P --> C["Coverage / comparison / explanation"]
  C --> H["Local UI / CLI / SDK"]
```

Third-party import adapters produce separately marked unsigned observations. They must never implicitly become signed history or create coverage expectations. Passport containers package material for transfer; their contents cannot enroll trust. Policy and reviewer verification use explicit independently held authority and versioned inputs. New intelligence outputs describe limiting evidence and uncertainty on top of verified or clearly unsigned inputs. No private collection or execution happens here.
