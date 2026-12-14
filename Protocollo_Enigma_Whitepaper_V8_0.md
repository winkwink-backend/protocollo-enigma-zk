# PROTOCOLLO ENIGMA (V8.0): Architettura Zero-Trust a Stato Effimero (Lifted ElGamal, $\text{FWHT}_{\text{EC}}$ e DLEQ)

**Data:** 14 Dicembre 2026  
**Versione:** 8.0 (Audit-Hardened Production Release)  
**Stato:** Chiusura integrale dei finding C1–C3, H1–H4 e M1–M2 emersi nell'Audit Avversariale  

---

## 1. Evoluzione Architetturale e Posizionamento Scientifico
Il **Protocollo Enigma V8.0** trasforma l'intuizione della polifonia dodecafonica in un protocollo crittografico completo di **aggregazione sicura e auditing Zero-Trust** per consorzi B2B e filiere regolamentate.

A seguito dei due cicli di audit indipendenti, la V8.0 stabilisce con rigore la separazione tra validazione di rete e conservazione storica:
* **Validatore Stateless ($O(M)$ RAM):** Il nodo validatore non accumula alcuno storico delle battute passate. Mantiene in memoria esclusivamente lo stato effimero corrente $(b, A_b, S_b)$ e firma crittograficamente ogni chiusura di battuta.
* **Persistenza Storica Off-Chain ($O(T \cdot M)$):** Nel rispetto del Teorema della Codifica di Sorgente di Shannon, i pacchetti delle singole battute sono custoditi *off-chain* dai partecipanti interessati e ancorati alla catena dei sigilli firmati $S_b$.

---

## 2. Soluzioni Crittografiche della Release V8.0

### 2.1 Chiusura di C2 (`[LINK-BROKEN]`): Lifted ElGamal 16-bit + $\text{FWHT}_{\text{EC}}$ + Sigma Link Proof
Nella V7.0 la nota cifrata scalare e il commitment Pedersen $C_i = v_i G + r_i H$ non erano legati da una prova pubblica di equivalenza. Nella V8.0:
1. Ogni valore $v_i \in [0, 2^{32}-1]$ viene scomposto in due chunk $(v_{\text{lo}}, v_{\text{hi}}) \in [0, 2^{16}-1]^2$ con $v_i = v_{\text{lo}} + 2^{16} v_{\text{hi}}$.
2. La *ZK Range Proof* a 32 bit produce i commitment parziali $(C_{\text{lo}}, C_{\text{hi}})$ tali che $C_{\text{lo}} + 2^{16} C_{\text{hi}} = C_i$.
3. Lo slot cifrato pubblica le coppie Lifted ElGamal $(U_{\text{lo}}, V_{\text{lo}}, U_{\text{hi}}, V_{\text{hi}})$ dove $V = v_{\text{chunk}} G + k \cdot PK_i$, mescolate dal Validatore tramite **$\text{FWHT}_{\text{EC}}$ direttamente sui punti della curva `secp256k1`**. Questo garantisce sicurezza **IND-CPA** (occultamento totale delle pause $v_i = 0$) e decifrazione client deterministica tramite **Baby-Step Giant-Step** (256 passi).
4. Una prova Sigma non interattiva a 6 equazioni (`zk_link_proof`) dimostra pubblicamente che $(C_{\text{lo}}, C_{\text{hi}})$ e i ciphertext ElGamal racchiudono lo stesso identico valore $v_i$.

### 2.2 Attribuzione delle Dispute Pairwise (`H1`): Firma Estesa + Chaum-Pedersen DLEQ
* L'intero `audit_payload` (`gid`, `p_map`, `D_i`, `ct`, `tag`) è incluso nell'hash firmato con Schnorr dal mittente, eliminando attacchi MITM di *griefing*.
* Se un partecipante malevolo firma un valore corrotto per il punto condiviso $P_{i,j}$ al fine di bloccare l'audit aggregato, la procedura `risolvi_disputa_pairwise` verifica le prove di uguaglianza dei logaritmi discreti (**Chaum-Pedersen DLEQ**) di entrambi i peer per ricostruire $P_{\text{canon}}$ e attribuire matematicamente la colpa (`COLPEVOLE_SLOT_i`).

### 2.3 Validazione Stretta ECC e Anti-Replay (`C3`, `M2`, `H2`, `M1`)
* `is_valid_point` ed `ecdh_shared_point` rifiutano punti `None`, coordinate non intere, punti fuori `secp256k1` e scalari nulli ($0 \bmod Q_{\text{EC}}$).
* Ogni transcript Fiat-Shamir, firma Schnorr, derivazione ECDH e sigillo di battuta include obbligatoriamente `instance_id`. Client e Auditor mantengono lo stato atteso `(expected_battuta, expected_armatura, expected_prev_sigillo)` e verificano la firma Schnorr del Validatore su ogni sigillo.

---

## 3. Riepilogo Chiusura Finding Audit

| ID | Severità | Finding Originale (V7.0) | Remediation Implementata (V8.0) |
| :--- | :--- | :--- | :--- |
| **C1** | **Critica** | Esposizione pubblica di `slot_bits`, `mu` e `pad` in Circom. | Segnali `v`, `r`, `mu`, `pad` e bit interni strettamente privati nel circuito stand-alone. |
| **C2** | **Critica** | Mancanza di legame ZK tra nota cifrata e Pedersen Commitment. | Lifted ElGamal 16-bit + $\text{FWHT}_{\text{EC}}$ + `zk_link_proof` a 6 equazioni su `secp256k1`. |
| **C3** | **Critica** | Accettazione di `sk=0` / `pk=None` in ECDH con segreto nullo. | Validazione rigorosa dei punti curva e rifiuto di scalari fuori $[1, Q_{\text{EC}}-1]$. |
| **H1** | **Alta** | `audit_payload` non firmato e assenza di attribution delle dispute. | Firma Schnorr sull'intero `audit_payload` + risoluzione dispute via prove DLEQ. |
| **H2** | **Alta** | Accettazione di pacchetti storici (*replay*) su Client e Auditor. | Freschezza obbligatoria + firma Schnorr del Validatore su `sigillo_contrappunto`. |
| **H3** | **Alta** | Divergenza di campo tra Python ($2^{127}-1$) e Circom (`BN254`). | Motore Python unificato su `secp256k1`; circuito R1CS allineato sul campo nativo `BN254`. |
| **H4** | **Alta** | Pesi di audit non vincolati ($w_i = 0$ banale o pesi arbitrari). | Validazione $w_i \in \{-1, 0, +1\}$ e non-banalità in Python e nel circuito Circom. |
| **M1** | **Media** | Assenza di separazione tra istanze/reti diverse. | Parametro `instance_id` vincolato in tutti gli hash di dominio e transcript. |
| **M2** | **Media** | `TypeError` su input malformati in `is_valid_point`. | Controlli di tipo e range prima di ogni operazione aritmetica modulare. |

---

## 4. Artefatti di Riferimento per Audit
1. **`enigma_v8_0_audit.py`** (codice Python autonomo con Lifted ElGamal, $\text{FWHT}_{\text{EC}}$, DLEQ e suite completa degli 8 PoC avversariali superati).
2. **`enigma_v8_0_circuits.circom`** (circuito Circom 2.1.6 stand-alone senza dipendenze esterne, pronto per `circomspect` e `Zkao`).
