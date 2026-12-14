## Protocollo Enigma (V9.2) / Enigma Protocol (V9.2)
https://doi.org/10.5281/zenodo.25206156

**Aggregazione Verificabile Privacy-Preserving su secp256k1 con Validatore Stateless, Chiavi Efimere e Garanzie Algebriche di Non-Deducibilità**  
*Privacy-Preserving Verifiable Aggregation on secp256k1 with Stateless Validator, Ephemeral Keys, and Algebraic Non-Deducibility Guarantees*

---

## Panoramica / Overview

**🇮🇹 Italiano**  
Questo repository contiene la specifica tecnica di riferimento (`Protocollo_Enigma_Whitepaper_V9_2.md`) e l'implementazione single-codebase in puro Python (`enigma_v9_2_best.py`, zero dipendenze esterne) del **Protocollo Enigma V9.2**.  
Il protocollo consente la registrazione verificabile di grandezze discrete $v_i \in [0, 2^{32}-1]$ su cicli discreti (*battute*) e il loro audit aggregato privacy-preserving senza Terze Parti Fiduciarie (*No-TTP*).

**🇬🇧 English**  
This repository contains the reference technical specification (`Protocollo_Enigma_Whitepaper_V9_2.md`) and the pure-Python single-codebase implementation (`enigma_v9_2_best.py`, zero external dependencies) of the **Enigma Protocol V9.2**.  
The protocol enables verifiable recording of discrete quantities $v_i \in [0, 2^{32}-1]$ across discrete rounds (*battute*) and their privacy-preserving aggregate audit without a Trusted Third Party (*No-TTP*).

---

## Contenuto del Repository / Repository Contents

* **`Protocollo_Enigma_Whitepaper_V9_2.md`**: Whitepaper tecnico completo (architettura crittografica, modello di minaccia, analisi di sicurezza e benchmark).
* **`enigma_v9_2_best.py`**: Implementazione di riferimento completa in puro Python (aritmetica su `secp256k1`, prove ZK, cifratura omomorfa, validatore stateless, audit con `global_check` e suite di test avversariali).

---

## Caratteristiche Crittografiche / Cryptographic Features

* **Pedersen Commitments & 32-bit ZK Range Proofs:** Protocollo Sigma-OR non interattivo (Fiat-Shamir nel Random Oracle Model) con ricostruzione dei bit tramite algoritmo di Horner.
* **Cifratura Lifted ElGamal collegata:** Suddivisione in chunk a 16 bit con decifratura Baby-Step Giant-Step (BSGS) e *Sigma Equality Link Proof* a 6 equazioni per occultare l'inattività ($v_i = 0$) e vincolare crittograficamente il valore cifrato al commitment.
* **Validatore Stateless & Firme Schnorr:** Verifica deterministica su registri fissati localmente (*pinning*) con prevenzione di chiavi pubbliche degeneri o non canoniche.
* **Audit Zero-Trust & Forward Secrecy:** Mascheramento pairwise derivato da chiavi ECDH efimere per-battuta, attribuzione crittografica delle dispute tramite prove Chaum-Pedersen DLEQ e verifica algebrica esatta su $\mathbb{Q}$ (`global_check`) contro attacchi per sottrazione tra gruppi sovrapposti e collusione tra Auditor.

---

## Esecuzione Rapida / Quick Start

### Requisiti / Requirements
* **Python 3.8+** (nessuna libreria esterna richiesta / *no external dependencies required*).

### Avvio dei test / Running the test suite
```bash
git clone https://github.com
cd protocollo-enigma-zk
python3 enigma_v9_2_best.py
```

Lo script esegue automaticamente:
1. `self_test()` delle primitive crittografiche (curva `secp256k1`, Schnorr, Pedersen, Range Proof, Lifted ElGamal + Link Proof, DLEQ).
2. Simulazione end-to-end del protocollo (registrazione, battute, audit aggregato e risoluzione dispute).
3. Suite di test avversariali (replay, range overflow, chiavi malformate, attacchi di differenziazione su $\mathbb{Q}$).

*(Tempo di esecuzione indicativo: ~45–50 secondi in puro Python).*

---

## Avvertenza / Disclaimer

Questo codice costituisce un'implementazione di riferimento e di ricerca crittografica. Non è stato sottoposto a un audit di sicurezza formale da terze parti indipendenti e non deve essere utilizzato in ambienti di produzione per la protezione di dati critici.

*This codebase is a cryptographic research and reference implementation. It has not undergone a formal independent third-party security audit and must not be used in production environments to protect critical data.*

---

## Licenza / License

* **Codice sorgente / Source code (`enigma_v9_2_best.py`):** [MIT License](https://opensource.org)
* **Documentazione / Whitepaper (`Protocollo_Enigma_Whitepaper_V9_2.md`):** [CC-BY-4.0](https://creativecommons.org)

  ```
