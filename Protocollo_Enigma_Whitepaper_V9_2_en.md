# Enigma Protocol (V9.2)
## Verifiable Privacy-Preserving Aggregation on secp256k1 with Stateless Validator, Ephemeral Keys, and Algebraic Non-Deducibility Guarantees

**Version:** 9.2 ("best security & stability")  
**Date:** 14 December 2026  
**Status:** Reference technical specification, accompanied by the Python implementation `enigma_v9_2_best.py`  
**Classification:** Applied cryptography / Distributed systems  
**Suggested license:** MIT for code, CC-BY-4.0 for text

---

## Abstract

This document formalizes the **Enigma Protocol V9.2**, a single-codebase cryptographic
protocol on the **secp256k1** elliptic curve for verifiable registration of discrete
quantities $v_i \in [0, 2^{32}-1]$ over discrete cycles (*beats*) and their aggregate
privacy-preserving audit **without Trusted Third Parties** (No TTP).

V9.2 consolidates the V9.0 line and incorporates six security/robustness fixes
(P0.1–P0.5) and a batch-verification utility (P1.1) that emerged from the adversarial
static analysis of V9.0. The architecture drops every redundant component (FWHT,
parallel finite fields, BN254 circuits) and concentrates security on standardized
primitives:

1. **Pedersen Commitments** with **32-bit ZK Range Proof** via non-interactive
   Sigma-OR protocol (Fiat-Shamir in the ROM).
2. **Lifted ElGamal encryption** at 16-bit chunks, bound to the commitment via a
   **6-equation Sigma Link Proof** that hides pauses ($v_i = 0$) and prevents any
   discrepancy between encrypted and committed values.
3. **Client Schnorr signatures**, embedded in the packets and verified against
   locally pinned key registries, making it impossible for a dishonest Validator to
   forge contributions.
4. **Zero-sum aggregation** with **per-beat ephemeral ECDH keys** (Forward Secrecy),
   **cryptographic attribution of disputes** via Chaum–Pedersen DLEQ, and
   **exact verification over $\mathbb{Q}$** against subtractions across overlapping
   groups.
5. **Lightweight synchronization** of nodes that skipped beats, via Validator-signed
   headers.

The specification is accompanied by an integrated adversarial suite covering known
cases, plus a callable `self_test()` for quick environment validation.

---

## Table of contents

1. Introduction and architectural rationale
2. System model and formal threat model
3. Cryptographic specification
4. Security analysis
5. Experimental validation
6. Operational limits and future work
7. Changelog vs V9.0
8. References

---

## 1. Introduction and architectural rationale

Distributed-ledger traceability and reporting systems (e.g., PDO agri-food supply
chains or inter-institutional financial flows) require a strict balance among three
often conflicting properties:

- **Confidentiality** of individual participants, including hiding inactivity
  ($v_i = 0$, "pause").
- **Verifiability** of aggregates and conservation invariants by an external auditor.
- **State containment** on validator nodes.

In iterations V5.2–V8.0, data obfuscation relied on a Fast Walsh-Hadamard Transform
(FWHT) over a finite field or elliptic-curve points. Independent adversarial reviews
showed that a public, keyless FWHT is cryptographically neutral (invertible by any
observer) and introduces superfluous complexity.

Version **V9.0** applied a radical simplification by subtraction: removal of the FWHT
and unification of the protocol into a single secp256k1 engine. **V9.2** preserves the
V9.0 cryptographic specification unchanged and adds defense-in-depth plus robustness
fixes that emerged from static analysis.

### 1.1 Comparison with literature

| Property | Bonawitz et al. (CCS 2017) | zkLedger (NSDI 2018) | **Enigma V9.2** |
|---|---|---|---|
| Untrusted validator / server | Partial | Yes (append-only) | **Yes** ($O(M)$ state, client signatures) |
| Range proof against negatives | No | Yes (tabular) | **Yes** (32-bit Sigma-OR) |
| Ciphertext ↔ commitment link | No | Yes (tokens) | **Yes** (16-bit ElGamal + 6-eq Sigma Link) |
| Exact sum extraction by Auditor | Yes (masks) | No | **Yes** (ephemeral ECDH) |
| Overlapping-groups protection | N/A | External | **Yes** (Gaussian elimination over $\mathbb{Q}$) |
| In-round dropout tolerance | Yes (Shamir SS) | Yes | No (exclusion + new round) |

---

## 2. System model and formal threat model

### 2.1 Actors and strict key separation

The system operates with $M \ge 3$ registered slots on **secp256k1** of prime order
$Q_{ec}$, identified by a unique instance identifier $\mathrm{ID}_{inst}$.

Each client $i \in \{0,\dots,M-1\}$ holds **three rigorously separated key types**:

1. **Signing key** $(sk_{sign,i}, PK_{sign,i})$ — used exclusively for Schnorr signatures.
2. **Encryption key** $(sk_{enc,i}, PK_{enc,i})$ — used exclusively for ElGamal
   encryption/decryption of one's own slot; never used in ECDH or in dispute DLEQ.
3. **Ephemeral ECDH key** $(eph\_sk_{i,b}, eph\_PK_{i,b})$ — freshly generated at each
   beat $b$, announced under signature $sk_{sign,i}$, used only for pairwise masks
   and encrypted delivery to the Auditor in beat $b$, and **wiped at beat completion**.

The Validator $V$ holds $(sk_{val}, PK_{val})$; each Auditor $A$ holds
$(sk_{aud}, PK_{aud})$.

Every Client and every Auditor locally pins the vectors of registered public keys
$(PK_{sign}, PK_{enc})$ at initial configuration, rejecting packets that tamper with
them.

### 2.2 Threat model

Assuming the hardness of **ECDLP** on secp256k1, the **PRF/MAC** security of
HMAC-SHA256, and SHA-256 collision resistance in the **Random Oracle Model** (ROM),
we consider the following PPT adversaries:

- **Dishonest Validator $V^*$**: controls $sk_{val}$, knows all public keys, and sees
  all public traffic. Denied goal: forge or modify the encrypted value or commitment
  of an honest client, substitute registered keys in the packet, or inject
  unapproved audit configurations.
- **Curious Auditor $A^*$**: controls $sk_{aud}$ and is possibly supported by up to
  **1 colluding client inside the audit group $S$** ($|S| \ge 3$). Denied goal:
  derive any single $v_i$ or distinguish $v_i = 0$ for honest members, either directly
  or by subtracting totals of overlapping groups assigned to the same Auditor.
  *(Note: for configurations with `global_check=True`, the analysis extends to
  collusion among distinct Auditors; without `global_check`, distinct Auditors with
  different $PK_{aud}$ are assumed non-colluding.)*
- **Malicious client $C^*_k$**: attempts to submit $v_k < 0$ or $v_k \ge 2^{32}$, to
  misalign ElGamal and Pedersen ($v_{enc} \ne v_{com}$), to forge its own audit share,
  to impersonate another slot, or to induce an unattributable DoS by tampering with
  $P_{i,j}$. Also attempts to abuse the dispute procedure as a decryption oracle on
  arbitrary points, or to recover secrets of closed beats.
- **Network intermediary / Replay attacker $M^*$**: intercepts, modifies, or replays
  packets from previous beats or from a different instance
  ($ID'_{inst} \ne ID_{inst}$).

---

## 3. Cryptographic specification (Enigma V9.2)

### 3.1 Canonical point validation and hardened ECDH

Every elliptic point $P$ received from the outside is validated by checking that it
is a pair $(x,y) \in \mathbb{Z}^2$ (explicitly excluding booleans, strings, `None`,
and the point at infinity $\mathcal{O}$) with $0 \le x,y < P_{ec}$ and
$y^2 \equiv x^3 + 7 \pmod{P_{ec}}$.

The primitive $\mathrm{ECDH}(sk, PK)$ enforces $1 \le sk < Q_{ec}$, checks canonical
validity of $PK$, and ensures the resulting shared point is not $\mathcal{O}$.

### 3.2 Pedersen Commitment, 32-bit Range Proof, and linked Lifted ElGamal

The second generator $H \in \text{secp256k1}$ is derived in a verifiable (NUMS)
fashion via $\mathrm{SHA\text{-}256}(\text{"ENIGMA\_V9\_NUMS\_H"} \parallel \mathrm{ctr})$
with an incremental counter.

For a value $v_i \in [0, 2^{32}-1]$ split into two 16-bit chunks
$v_i = v_{lo} + 2^{16}v_{hi}$:

**1. Commitment and Range Proof.** With $r_i \xleftarrow{\$} \mathbb{Z}_{Q_{ec}}^*$,
the client computes $C_i = v_i G + r_i H$ and generates the 32-bit Sigma-OR proof in
context:

$$ctx_{i,b} = (b \parallel i \parallel \mathrm{prev\_sigillo}_{b-1} \parallel H_{cfg})$$

returning the partial factors $(r_{lo}, r_{hi})$ such that:

$$C_{lo} = v_{lo}G + r_{lo}H, \quad C_{hi} = v_{hi}G + r_{hi}H, \quad C_{lo} + 2^{16}C_{hi} = C_i.$$

Verification reconstructs $(C_{lo}, C_{hi})$ in $O(K)$ time via Horner's method.

**2. Chunked ElGamal encryption.** With $k_{lo}, k_{hi} \xleftarrow{\$} \mathbb{Z}_{Q_{ec}}^*$:

$$U_{lo} = k_{lo}G, \quad V_{lo} = v_{lo}G + k_{lo}PK_{enc,i},$$
$$U_{hi} = k_{hi}G, \quad V_{hi} = v_{hi}G + k_{hi}PK_{enc,i}.$$

Even for $v_i = 0$ (pause), $(U,V)$ is semantically secure (IND-CPA) under DDH.
Client-side decryption computes $V - sk_{enc,i} U = v_{chunk}G$ and solves the
discrete log on $[0, 65535]$ via Baby-Step Giant-Step with a 256-point precomputed
table.

**3. Sigma Equality Link Proof (6 equations).** The prover draws six blinds
$(w_{lo}, w_{hi}, w_{r1}, w_{r2}, w_{k1}, w_{k2})$ and computes:

$$T_{C,lo} = w_{lo}G + w_{r1}H, \quad T_{U1} = w_{k1}G, \quad T_{V1} = w_{lo}G + w_{k1}PK_{enc,i},$$
$$T_{C,hi} = w_{hi}G + w_{r2}H, \quad T_{U2} = w_{k2}G, \quad T_{V2} = w_{hi}G + w_{k2}PK_{enc,i}.$$

The Fiat-Shamir challenge $e \in \mathbb{Z}_{Q_{ec}}$ is derived from the complete
transcript (including $\mathrm{ID}_{inst}$, $ctx_{i,b}$, $PK_{enc,i}$, $C_{lo}$,
$C_{hi}$, $U_{lo}$, $V_{lo}$, $U_{hi}$, $V_{hi}$, and the six $T$ commitments); the
responses are $s_\bullet = (w_\bullet + e \cdot x_\bullet) \bmod Q_{ec}$.

### 3.3 Ephemeral round protocol, zero-trust audit, and complete signatures

Each beat $b$ has two phases:

**Phase 1 (Ephemeral Announcement).** Each client generates
$(eph\_sk_{i,b}, eph\_PK_{i,b})$ and signs
$(b \parallel i \parallel \mathrm{prev\_sigillo}_{b-1} \parallel eph\_PK_{i,b})$
with $sk_{sign,i}$.

**Phase 2 (Contribution and Audit).** Each member $i \in S$ of an audit group
verifies peers' ephemeral announcements via pinned $PK_{sign}$ keys, and computes:

$$K_{i,j,b} = \mathrm{ECDH}(eph\_sk_{i,b}, eph\_PK_{j,b})$$

deriving masks $(s_{i,j}^{(v)}, s_{i,j}^{(r)})$ and
$P_{i,j} = s_{i,j}^{(v)}G + s_{i,j}^{(r)}H$ in a context that includes the audit
configuration hash $H_{cfg}$.

The net masks $(\Delta_i^{(v)}, \Delta_i^{(r)})$ and
$D_i = \sum_{j>i} P_{i,j} - \sum_{j<i} P_{j,i}$ satisfy:

$$\sum_{i \in S} \Delta_i^{(v)} \equiv \sum_{i \in S} \Delta_i^{(r)} \equiv 0 \pmod{Q_{ec}}.$$

The client encrypts $(\tilde{v}_i, \tilde{r}_i) = (w_i v_i + \Delta_i^{(v)}, w_i r_i + \Delta_i^{(r)})$
toward $PK_{aud}$ using a key derived from $\mathrm{ECDH}(eph\_sk_{i,b}, PK_{aud})$
(HMAC-SHA512 + HMAC-SHA256 tag).

**Omnibus Schnorr signature.** The client signs with $sk_{sign,i}$ the entire
contribution, including $H_{cfg}$, $eph\_PK_{i,b}$, ElGamal points, $C_i$, and the
canonical hash of the full `audit_payload` ($D_i$, `p_map`, ciphertext, and tag).

At beat closure, the Validator verifies all signatures, proofs, and the pairwise
equality $P_{i,j} = P_{j,i}$; it computes the seal $S_b = \mathrm{SHA\text{-}256}(\dots)$
and signs $(\mathrm{ID}_{inst} \parallel b \parallel \mathrm{prev\_sigillo}_{b-1} \parallel S_b)$
with $sk_{val}$. The resulting packet explicitly includes the Schnorr signatures of
all $M$ clients.

### 3.4 Algebraic constraints on the audit-group configuration

Let $W_{aud} \in \{-1,0,+1\}^{m \times M}$ be the weight matrix of all groups attached
to the same Auditor $PK_{aud}$, and let $C_{att} \subseteq \{0,\dots,M-1\}$ be the
indices with at least one non-null weight in $W_{aud}$. The validation function
enforces:

1. $|S_g| \ge 3$ and $w_{g,i} \in \{-1, +1\}$ for each group $g$ and member $i \in S_g$.
2. **Direct non-deducibility:** $\forall c \in C_{att},\; e_c \notin \mathrm{rowspace}_\mathbb{Q}(W_{aud})$.
3. **1-collusion resistance:** $\forall j \in C_{att},\; \forall c \in C_{att} \setminus \{j\},\; e'_c \notin \mathrm{rowspace}_\mathbb{Q}(W_{aud,-j})$.

If `global_check=True`, a **global** check is added on the union of all Auditors'
matrices (against cross-Auditor collusion).

Both checks are performed via exact Gaussian elimination over $\mathbb{Q}$
(`fractions.Fraction`), preventing any subtraction attack between overlapping groups
(e.g., $[1,1,1,0]$ and $[1,1,1,-1]$ under the same Auditor).

### 3.5 Dispute resolution via DLEQ and header synchronization

If two validly signed contributions report $P_{i,j} \ne P_{j,i}$, the beat is
aborted before touching state (`PairwiseDisputeError`). The Validator requests from
both nodes the shared key $K$ accompanied by a **Chaum–Pedersen DLEQ** proof
($\log_G(eph\_PK_i) = \log_{eph\_PK_j}(K)$).

The `risolvi_disputa_pairwise` procedure pre-verifies the original Schnorr signatures
of both contributions and cryptographically identifies the node that signed a $P_{i,j}$
different from the canonical value derived from $K$.

For operational continuity when an Auditor (or Client) skips one or more beats,
`sincronizza_da_headers` accepts a sequence of lightweight headers
$(b, \mathrm{prev\_sigillo}_{b-1}, S_b, \sigma_{val,b})$, checks continuity and the
Validator's Schnorr signature, and rejects any replay with
$b \le \mathrm{last\_verified\_battuta}$ (a distinct `gid` on the current round for
the Auditor is the only allowed exception).

---

## 4. Security analysis

### Theorem 4.1 (Unforgeability against a dishonest Validator)

A dishonest Validator $V^*$ controlling $sk_{val}$ and knowing $PK_{sign}, PK_{enc}$
cannot make an honest Client $i$ or an Auditor accept a value $v'_i$ or an audit
configuration not signed by $sk_{sign,i}$, under EUF-CMA security of Schnorr
signatures in the ROM.

**Proof.** Every Client and every Auditor keeps the pinned vectors
$(PK_{sign}, PK_{enc})$ locally. `verifica_pubblica_battuta` checks that the packet
matches those vectors and verifies the Schnorr signature of each of the $M$ slots on
the canonical message containing
$(b, \mathrm{prev\_sigillo}, H_{cfg}, C_i, U, V, eph\_PK, H_{audit})$.
A packet forged by $V^*$ without $sk_{sign,i}$ violates at least one Schnorr
signature or attempts to alter the registered keys, and is immediately rejected. □

### Theorem 4.2 (Ciphertext–commitment binding and pause hiding)

Under ECDLP on secp256k1 and DDH in the ROM, a valid proof guarantees that the value
decryptable by $sk_{enc,i}$ matches the value committed in $C_i$,
$v_i \in [0, 2^{32}-1]$. Moreover, no PPT adversary—external or Validator—can
distinguish $v_i = 0$ from $v_i \ne 0$.

**Proof.** From special soundness of the Sigma-OR Range Proof and the Horner check
$C_{lo} + 2^{16}C_{hi} = C_i$, $(C_{lo}, C_{hi})$ commit to integers
$(v_{lo}, v_{hi}) \in [0, 65535]^2$. From special soundness of the 6-equation Sigma
Link Proof, the same scalars $(v_{lo}, v_{hi})$ satisfy
$V_{lo} - k_{lo}PK_{enc,i} = v_{lo}G$ and $V_{hi} - k_{hi}PK_{enc,i} = v_{hi}G$,
uniquely fixed by $U_{lo} = k_{lo}G$ and $U_{hi} = k_{hi}G$. Hiding of $v_i = 0$
follows from IND-CPA security of ElGamal under DDH, perfect hiding of Pedersen, and
the SHVZK property of Sigma proofs. □

### Theorem 4.3 (Forward secrecy of disputes and audit non-deducibility)

Resolving a dispute on the aborted beat $b$ does not compromise the pairwise masks of
any finalized beat $b' \ne b$, nor the key $sk_{enc,i}$. Furthermore, for
configurations approved by `verifica_sicurezza_gruppi_audit`, the Auditor learns no
individual $v_i$ even with 1 colluding client (with `global_check=True`, the guarantee
extends to cross-Auditor collusion).

**Proof.** `genera_prova_disputa` operates only on $eph\_sk_{i,b}$ of unfinalized
rounds (wiped at beat completion and tracked in `finalized_rounds`), and
authenticates the peer contribution via $PK_{sign}$, preventing the use of $sk_{enc,i}$
or arbitrary points ($U_{lo}$). Every $K_{i,j,b}$ of beat $b$ is independent of
$K_{i,j,b'}$ by DDH on fresh ephemeral keys. For the audit, the check
$\tilde{v}_i G + \tilde{r}_i H = w_i C_i + D_i$ binds every share (under ECDLP), while
$e'_c \notin \mathrm{rowspace}_\mathbb{Q}(W_{aud,-j})$ implies a non-trivial null
vector $z \in \ker(W_{aud,-j})$ with $z_c \ne 0$, leaving $v_c$ undetermined even
after fixing any colluder's values. □

### Theorem 4.4 (Pairwise coherence in public verification — P0.1)

`verifica_pubblica_battuta` rejects packets where, for some group $g$ and pair $(i,j)$,
$P_{i,j} \ne P_{j,i}$ or $D_i \ne \sum_{j>i} P_{i,j} - \sum_{j<i} P_{j,i}$.

**Proof.** `_verifica_coerenza_audit` iterates over all groups and all pairs
$(i,j) \in S_g^2$, checks $P_{i,j} = P_{j,i}$ and recomputes $D_i$ from `p_map`;
any discrepancy returns `False`. □

### Theorem 4.5 (Rejection of degenerate Schnorr — P0.3)

`schnorr_verify` rejects the pair $(R, s)$ with $s = 0$ and $R = -e \cdot PK$, where
`ec_mul_G(s)` and `ec_add(R, ec_mul(e, pk))` are both $\mathcal{O}$.

**Proof.** The code explicitly checks `if lhs is None or rhs is None: return False`
before comparison. □

---

## 5. Experimental validation

The adversarial suite integrated in `enigma_v9_2_best.py` ($M = 6$ actors: three
producers, transporter, packager, retailer; two independent Auditors for producer
sum and economic conservation) has been executed in pure Python without external C
libraries. The suite includes:

- `self_test()` of primitives (~0.5 s).
- Happy path over two beats with realistic values and pauses ($v_i = 0$).
- Liveness: Auditor skipping B1 syncs via header, verifies B2, rejects B1 replay.
- Attack #1: dishonest Validator + `registered_sign_pks` swap — blocked.
- Attack #2: audit group with $|S| < 3$ — blocked.
- Attack #3: overlapping groups under the same Auditor — blocked.
- Attack #4: dispute with falsified `p_map` — blocked and attributed via DLEQ.
- Attack #5: `genera_prova_disputa` on a finalized beat or with injected $U_{lo}$ —
  blocked.
- Forward Secrecy: ephemeral keys wiped; dispute $K$ does not recover B1 `p_map`.
- P0.1: injected pairwise mismatch in B1 packet → rejected.
- P0.2: `finalized_rounds` populated, `ephemeral_dh` wiped.
- P0.3: degenerate Schnorr rejected.
- P0.5: `global_check=True` detects cross-Auditor collusion; safe configuration
  accepted.
- P1.1: batch Schnorr accepts valid, rejects tampered.
- Stability: malformed inputs (`gruppi_audit=None`, `battuta=True`, non-string
  `sigillo`, `audit_payload=None`, `instance_id=None`) handled without uncaught
  exceptions.

Expected runtime on Colab: **~47 s**.

> **Note:** the suite verifies functional correctness and covers known attacks. It is
> not a substitute for an independent third-party cryptographic audit.

---

## 6. Operational limits and future work

Three aspects remain for production deployment:

1. **Range-proof bandwidth and latency.** The 32-bit Sigma-OR produces
   $32 \times 5$ group elements per client per beat; it dominates cost. Replacing it
   with *Bulletproofs* (~12 group elements) would cut bandwidth by ~13× and time by
   ~8×, at the cost of C binding (`libsecp256k1` / Rust `bulletproofs`) and formal
   re-verification.
2. **No in-round dropout tolerance.** A non-responsive participant requires exclusion
   and repetition of the ephemeral phase. A Bonawitz-style variant with Shamir secret
   sharing over pairwise masks is possible but requires protocol changes.
3. **Cross-Auditor collusion.** `global_check=True` closes the vector within the
   union of matrices; without `global_check`, the threat model assumes distinct
   Auditors with different $PK_{aud}$ do not collude. This must be explicitly
   documented during configuration.

**Suggested next steps (in priority order):**

- Auditor key rotation with explicit `epoch` in `ctx_bytes`.
- Client co-signed audit configuration (blocks Validator equivocation on config).
- Gossip of signed seals among clients (blocks Validator equivocation on packets).

---

## 7. Changelog vs V9.0

**V9.0** — Cryptographic specification and `enigma_v9_0.py` implementation.

**V9.1** — Six fixes emerging from adversarial static analysis:

| ID | Fix | Impact |
|---|---|---|
| P0.1 | `_verifica_coerenza_audit` in `verifica_pubblica_battuta` | Closes spec gap: clients and auditors check pairwise+$D_i$ |
| P0.2 | `finalized_rounds` + ephemeral key wipe | True Forward Secrecy even with clients skipping verifications |
| P0.3 | `schnorr_verify` rejects `None == None` | Formal correctness on degenerate cases |
| P0.4 | Range proof: re-draw `r_k` if `bits[k]=0` | Robustness: avoids crash on $C_k = \mathcal{O}$ |
| P0.5 | optional `global_check` in `verifica_sicurezza_gruppi_audit` | Closes cross-Auditor collusion if enabled |
| P1.1 | `schnorr_batch_verify` | Batch-verification utility (probabilistically sound) |

**V9.2** — Defense-in-depth and stability:

- `gruppi_audit: None -> {}` normalization at all entry points.
- Strict type checks in `verifica_header`: rejects boolean `battuta`, non-bytes
  `instance_id`, non-string `sigillo`.
- Structural validation of `audit_payload` (`dict`, `p_map dict`, valid-point $D_i$)
  on receipt.
- `audit_cfg_hash` validated as 64-hex-char `bytes` before `bytes.fromhex`.
- Callable `self_test()`: primitive check in ~0.5 s.
- Stability tests (malformed inputs) in the suite.

The cryptographic specification is **unchanged** from V9.0; V9.1 and V9.2 only add
defense-in-depth and robustness fixes.

---

## 8. References

- [1] K. Bonawitz, V. Ivanov, B. Kreuter, et al. *Practical Secure Aggregation for
  Privacy-Preserving Machine Learning*, CCS 2017.
- [2] N. Narula, W. Vasquez, M. Virza. *zkLedger: Privacy-Preserving Auditing for
  Distributed Ledgers*, NSDI 2018.
- [3] C. P. Schnorr. *Efficient signature generation by smart cards*, Journal of
  Cryptology, 1991.
- [4] D. Chaum, T. P. Pedersen. *Wallet Databases with Observers*, CRYPTO 1992.
- [5] T. P. Pedersen. *Non-Interactive and Information-Theoretic Secure Verifiable
  Secret Sharing*, CRYPTO 1991.
- [6] B. Bünz, J. Bootle, D. Boneh, et al. *Bulletproofs: Short Proofs for Confidential
  Transactions and More*, S&P 2018.
- [7] Certicom Research. *SEC 2: Recommended Elliptic Curve Domain Parameters*,
  Version 2.0, 2010. (secp256k1)
- [8] S. Goldwasser, S. Micali, R. Rivest. *A Digital Signature Scheme Secure Against
  Adaptive Chosen-Message Attacks*, SIAM J. Computing, 1988. (EUF-CMA)

---

*End of document.*