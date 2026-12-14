# Protocollo Enigma (V8.0) – Zero-Trust Ephemeral-State Ledger & ZK Auditing

**Protocollo Enigma** is an experimental cryptographic architecture for distributed ledgers that eliminates linear state bloat on validator nodes by replacing traditional block accumulation with orthogonal polyphonic superpositions (Fast Walsh-Hadamard Transform), discrete epoch resets (*Battute*), and Zero-Knowledge auditing.

## Architecture Overview (V8.0 Audit-Hardened)
* **Stateless Validator (O(M) RAM):** Validators maintain only the current epoch state `(b, A_b, S_b)` and sign each epoch closure using Schnorr signatures over `secp256k1`. Historical epoch payloads reside *off-chain* under client custody.
* **IND-CPA Pause Concealment & ZK Link (`C2`):** Values `v_i` in `[0, 2^32 - 1]` are split into 16-bit chunks, encrypted via Lifted ElGamal on `secp256k1`, and mixed via `FWHT_EC`. A 6-equation non-interactive Sigma Equality Proof (`zk_link_proof`) binds the encrypted slots to their 32-bit Pedersen Range Proofs.
* **Zero-Trust Aggregate Auditing (`Eco Retrogrado` & `DLEQ`):** Consortia and regulators verify conservation laws (`sum(w_i * v_i) = 0` with `w_i` in `{-1, 0, +1}`) without a Trusted Third Party via Zero-Sum Pairwise ECDH blinding and Chaum-Pedersen DLEQ dispute attribution (`H1`).
* **Standalone R1CS Circuits (`BN254`):** Companion Circom 2.1.6 circuits (`enigma_v8_0_circuits.circom`) enforce private bit decomposition, affine slot encryption, and non-trivial ternary audit weights.

## Repository Contents
* `Protocollo_Enigma_Whitepaper_V8_0.md` — Formal mathematical specification, threat model, and post-audit remediation matrix (`C1–C3`, `H1–H4`, `M1–M2`).
* `enigma_v8_0_audit.py` — Dependency-free Python reference implementation and full adversarial Proof-of-Concept (PoC) test suite.
* `enigma_v8_0_circuits.circom` — Standalone Circom 2.1.6 R1CS circuit verified against static analysis.

## Verification & Audit Logs
* **Static Circuit Analysis (Trail of Bits `circomspect`):**
  ```text
  circomspect --allow signal-assignment enigma_v8_0_circuits.circom
  circomspect: No issues found.
  ```
* **Adversarial Cryptographic PoC Suite (`enigma_v8_0_audit.py`):**
  ```text
  === REPORT VERIFICA PROTOCOLLO ENIGMA V8.0 ===
  [OK] C2 LINK-BROKEN (nota 10 / commitment 99): BLOCCATO da Sigma Link Proof
  [OK] C3/M2 ECDH-NULL, invalid-curve (1,1), sk=0, TypeError: BLOCCATI
  [OK] H1 AUDIT-DOS MITM bloccato da Schnorr + Disputa attribuita via DLEQ (COLPEVOLE_SLOT_0)
  [OK] H2/M1 REPLAY storico, stesso round & cross-instance: BLOCCATI (freschezza + pk_val + instance_id)
  [OK] H4 Pesi audit w=0 / non in {-1, +1}: BLOCCATI
  ```
