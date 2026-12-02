# High-Level Architecture — Neutral Receiver

The receiver is independent of logical Server A and Server B. `NF3-A` and `NF3-B`
share an output-only Docker network with it and forward directly to it. Only the
cross-server gateway joins `net_a` and `net_b`, and only gateway traffic receives the
configured A–B impairment.

```mermaid
flowchart LR
  subgraph A[Logical Server A · net_a]
    GEN[Traffic generator]
    IN[Ingress dispatcher]
    FWA[NF1-A Firewall]
    IDSD[IDS dispatcher]
    IDSA[NF2-A IDS]
    MONA[NF3-A Monitor]
    GEN --> IN --> FWA --> IDSD --> IDSA --> MONA
  end

  GW[Cross-server gateway<br/>tc netem A↔B]

  subgraph B[Logical Server B · net_b]
    FWB[NF1-B Firewall]
    IDSB[NF2-B IDS]
    MONB[NF3-B Monitor]
    FWB --> IDSB --> MONB
  end

  subgraph N[Neutral egress · net_receiver]
    R[Receiver]
  end

  IN -. S2 new-flow offload .-> GW
  GW -. A→B .-> FWB
  IDSD -. S1 new-flow offload .-> GW
  GW -. A→B .-> IDSB
  IDSB -. S1 return B→A .-> GW
  GW -.-> MONA
  MONA == direct ==> R
  MONB == direct ==> R
```

## Strategy paths

```mermaid
flowchart TB
  S0["S0 · no scaling<br/>Ingress-A → NF1-A → NF2-A → NF3-A → Receiver<br/><b>0 A–B crossings</b>"]
  S1["S1 · IDS-only offload<br/>NF1-A → A→B → NF2-B → B→A → NF3-A → Receiver<br/><b>2 A–B crossings</b>"]
  S2["S2 · full-chain offload<br/>Ingress-A → A→B → NF1-B → NF2-B → NF3-B → Receiver<br/><b>1 A–B crossing</b>"]
```

The revised H2 compares matched, allowed, post-readiness offloaded flows. With the
same direct final egress, S1 has one more shaped crossing than S2, so its latency is
expected to grow faster as measured A–B RTT increases. This remains a hypothesis to
test rather than an assumed result.

## Enforced invariants

- The gateway route table has no receiver entry.
- No generator, dispatcher, NF1, NF2 or gateway attaches to `net_receiver`.
- S0 and non-offloaded traffic produce no gateway forwarding records.
- S1 and S2 offloaded allowed packets produce exactly two and one gateway records,
  respectively.
- The receiver accepts only packets whose final route target is `receiver`; correctness
  is still verified from the complete NF and dispatcher event chain.
