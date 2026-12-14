# Protocollo Enigma (V9.2)
## Aggregazione Verificabile Privacy-Preserving su secp256k1 con Validatore Stateless, Chiavi Efimere e Garanzie Algebriche di Non-Deducibilità

**Versione:** 9.2 ("best security & stability")  
**Data:** 14 dicembre 2026  
**Stato:** Specifica tecnica di riferimento, accompagnata da implementazione Python `enigma_v9_2_best.py`  
**Classificazione:** Crittografia applicata / Sistemi distribuiti  
**Licenza suggerita:** MIT per il codice, CC-BY-4.0 per il testo

---

## Abstract

Questo documento formalizza il **Protocollo Enigma V9.2**, un protocollo crittografico
single-codebase su curva ellittica **secp256k1** per la registrazione verificabile di
grandezze discrete $v_i \in [0, 2^{32}-1]$ su cicli discreti (*battute*) e il loro audit
aggregato privacy-preserving **senza Terze Parti Fiduciarie** (*No Trusted Third Party*).

La V9.2 consolida la linea V9.0 e incorpora sei correzioni di sicurezza/robustezza
(P0.1–P0.5) e un'utilità di verifica batch (P1.1) emerse dall'analisi statica avversariale
della V9.0. L'architettura elimina ogni componente ridondante (FWHT, campi finiti paralleli,
circuiti BN254) e concentra la sicurezza su primitive standardizzate:

1. **Pedersen Commitments** con **ZK Range Proof a 32 bit** tramite protocollo Sigma-OR
   non interattivo (Fiat-Shamir nel ROM).
2. **Cifratura Lifted ElGamal** a chunk da 16 bit, legata al commitment tramite
   **Sigma Link Proof a 6 equazioni** che occulta le pause ($v_i = 0$) e impedisce
   qualsiasi discrepanza tra valore cifrato e valore committato.
3. **Firme Schnorr** dei client, incluse nei pacchetti e verificate contro registri di
   chiavi fissati localmente (*pinning*), che rendono impossibile a un Validatore
   disonesto forgiare contributi.
4. **Aggregazione a somma nulla** con **chiavi ECDH efimere per-battuta** (Forward
   Secrecy), **attribuzione crittografica delle dispute** via Chaum–Pedersen DLEQ,
   e **verifica esatta su $\mathbb{Q}$** contro sottrazioni tra gruppi sovrapposti.
5. **Sincronizzazione leggera** dei nodi che hanno saltato battute, via header firmati
   dal Validatore.

La specifica è accompagnata da una suite avversariale integrata che copre i casi noti e
da un `self_test()` richiamabile per validare rapidamente l'ambiente.

---

## Indice

1. Introduzione e razionalizzazione architetturale
2. Modello di sistema e modello di minaccia formale
3. Specifica crittografica
4. Analisi di sicurezza
5. Validazione sperimentale
6. Limiti operativi e lavoro futuro
7. Changelog rispetto a V9.0
8. Riferimenti

---

## 1. Introduzione e razionalizzazione architetturale

I sistemi di tracciabilità e rendicontazione su registro distribuito (ad esempio filiere
agroalimentari DOP o flussi finanziari inter-istituzionali) richiedono un equilibrio
rigoroso tra tre proprietà spesso in conflitto:

- **Riservatezza** dei singoli partecipanti, incluso l'occultamento dell'inattività
  ($v_i = 0$, "pausa").
- **Verificabilità** di aggregati e invarianti di conservazione da parte di un revisore
  esterno.
- **Contenimento dello stato** sui nodi validatori.

Nelle iterazioni V5.2–V8.0 la sovrapposizione dei dati era affidata a una Trasformata
Rapida di Walsh-Hadamard (FWHT) su campo finito o su punti ellittici. Le verifiche
avversariali indipendenti hanno dimostrato che una FWHT pubblica e priva di chiave è
crittograficamente neutra (invertibile da qualunque osservatore) e introduce complessità
superflua.

La versione **V9.0** ha applicato una semplificazione radicale per sottrazione: rimozione
della FWHT e unificazione del protocollo in un singolo motore su secp256k1. La **V9.2**
mantiene invariata la specifica crittografica della V9.0 e aggiunge difese in profondità
e correzioni di robustezza emerse dall'analisi statica del codice.

### 1.1 Confronto con la letteratura

| Proprietà | Bonawitz et al. (CCS 2017) | zkLedger (NSDI 2018) | **Enigma V9.2** |
|---|---|---|---|
| Validatore / server untrusted | Parziale | Sì (append-only) | **Sì** (stato $O(M)$, firme client) |
| Range Proof contro negativi | No | Sì (tabellare) | **Sì** (Sigma-OR 32-bit) |
| Link cifrato ↔ commitment | No | Sì (token) | **Sì** (ElGamal 16-bit + Sigma Link 6-eq.) |
| Estrazione somma esatta Auditor | Sì (maschere) | No | **Sì** (ECDH efimero) |
| Protezione gruppi sovrapposti | N/A | Esterna | **Sì** (eliminazione Gauss su $\mathbb{Q}$) |
| Tolleranza dropout in-round | Sì (Shamir SS) | Sì | No (esclusione + nuovo round) |

---

## 2. Modello di sistema e modello di minaccia formale

### 2.1 Attori e separazione rigorosa delle chiavi

Il sistema opera con $M \ge 3$ slot registrati su **secp256k1** di ordine primo $Q_{ec}$,
identificati da un identificatore di istanza univoco $\mathrm{ID}_{inst}$.

Ogni client $i \in \{0,\dots,M-1\}$ detiene **tre tipologie di chiavi rigorosamente separate**:

1. **Chiave di firma** $(sk_{sign,i}, PK_{sign,i})$ — usata esclusivamente per firme Schnorr.
2. **Chiave di cifratura** $(sk_{enc,i}, PK_{enc,i})$ — usata esclusivamente per la
   cifratura/decifratura ElGamal del proprio slot; mai usata in ECDH né in DLEQ di disputa.
3. **Chiave ECDH efimera** $(eph\_sk_{i,b}, eph\_PK_{i,b})$ — generata ex novo a ogni
   battuta $b$, annunciata sotto firma $sk_{sign,i}$, impiegata solo per le maschere
   pairwise e l'invio cifrato all'Auditor nella battuta $b$, e **cancellata al
   completamento della battuta**.

Il Validatore $V$ detiene $(sk_{val}, PK_{val})$; ciascun Auditor $A$ detiene
$(sk_{aud}, PK_{aud})$.

Ogni Client e ogni Auditor fissano localmente (*pinning*) i vettori delle chiavi
pubbliche registrate $(PK_{sign}, PK_{enc})$ all'atto della configurazione iniziale,
rifiutando pacchetti che alterino tali chiavi.

### 2.2 Modello delle minacce

Assumendo la durezza di **ECDLP** su secp256k1, la sicurezza **PRF/MAC** di HMAC-SHA256
e la resistenza alle collisioni di SHA-256 nel **Random Oracle Model** (ROM), si
considerano i seguenti avversari PPT:

- **Validatore disonesto $V^*$**: controlla $sk_{val}$, conosce tutte le chiavi pubbliche
  e vede tutto il traffico pubblico. Obiettivo negato: fabbricare o modificare il valore
  cifrato o il commitment di un client onesto, sostituire le chiavi registrate nel
  pacchetto, o iniettare configurazioni di audit non approvate.
- **Auditor curioso $A^*$**: controlla $sk_{aud}$ ed è eventualmente supportato da fino a
  **1 client colludente interno al gruppo di audit $S$** ($|S| \ge 3$). Obiettivo negato:
  dedurre alcun singolo $v_i$ o distinguere $v_i = 0$ per i membri onesti, sia
  direttamente sia sottraendo totali di gruppi sovrapposti assegnati allo stesso Auditor.
  *(Nota: per configurazioni con `global_check=True`, l'analisi si estende a collusione
  tra Auditor distinti; in assenza di `global_check`, si assume che Auditor con
  $PK_{aud}$ diverse non colludano.)*
- **Client malevolo $C^*_k$**: tenta di inviare $v_k < 0$ o $v_k \ge 2^{32}$, di
  disallineare ElGamal e Pedersen ($v_{enc} \ne v_{com}$), di falsificare la propria
  quota nell'audit, di impersonare un altro slot, o di indurre un DoS non attribuibile
  alterando $P_{i,j}$. Tenta inoltre di sfruttare la procedura di disputa come oracolo
  di decifratura su punti arbitrari o di recuperare segreti di battute chiuse.
- **Intermediario di rete / Attaccante replay $M^*$**: intercetta, altera o riproduce
  pacchetti di battute precedenti o provenienti da un'altra istanza
  ($ID'_{inst} \ne ID_{inst}$).

---

## 3. Specifica crittografica (Enigma V9.2)

### 3.1 Validazione canonica dei punti ed ECDH blindato

Ogni punto ellittico $P$ ricevuto dall'esterno viene validato verificando che sia una
coppia $(x,y) \in \mathbb{Z}^2$ (escludendo esplicitamente tipi booleani, stringhe,
`None` e il punto all'infinito $\mathcal{O}$) con $0 \le x,y < P_{ec}$ e
$y^2 \equiv x^3 + 7 \pmod{P_{ec}}$.

La primitiva $\mathrm{ECDH}(sk, PK)$ impone $1 \le sk < Q_{ec}$, verifica la validità
canonica di $PK$ e accerta che il punto condiviso risultante non sia $\mathcal{O}$.

### 3.2 Pedersen Commitment, Range Proof 32-bit e Lifted ElGamal collegato

Il secondo generatore $H \in \text{secp256k1}$ è derivato in modo verificabile (NUMS)
tramite $\mathrm{SHA\text{-}256}(\text{"ENIGMA\_V9\_NUMS\_H"} \parallel \mathrm{ctr})$
con contatore incrementale.

Per un valore $v_i \in [0, 2^{32}-1]$ scomposto in due chunk da 16 bit
$v_i = v_{lo} + 2^{16}v_{hi}$:

**1. Commitment e Range Proof.** Estratto $r_i \xleftarrow{\$} \mathbb{Z}_{Q_{ec}}^*$,
il client calcola $C_i = v_i G + r_i H$ e genera la prova Sigma-OR a 32 bit nel contesto:

$$ctx_{i,b} = (b \parallel i \parallel \mathrm{prev\_sigillo}_{b-1} \parallel H_{cfg})$$

restituendo i fattori parziali $(r_{lo}, r_{hi})$ tali che:

$$C_{lo} = v_{lo}G + r_{lo}H, \quad C_{hi} = v_{hi}G + r_{hi}H, \quad C_{lo} + 2^{16}C_{hi} = C_i.$$

La verifica ricostruisce $(C_{lo}, C_{hi})$ in tempo $O(K)$ mediante algoritmo di Horner.

**2. Cifratura ElGamal a chunk.** Estratti $k_{lo}, k_{hi} \xleftarrow{\$} \mathbb{Z}_{Q_{ec}}^*$:

$$U_{lo} = k_{lo}G, \quad V_{lo} = v_{lo}G + k_{lo}PK_{enc,i},$$
$$U_{hi} = k_{hi}G, \quad V_{hi} = v_{hi}G + k_{hi}PK_{enc,i}.$$

Anche per $v_i = 0$ (pausa), $(U,V)$ è semanticamente sicuro (IND-CPA) sotto DDH.
La decifratura lato client calcola $V - sk_{enc,i} U = v_{chunk}G$ e risolve il
logaritmo discreto su $[0, 65535]$ tramite Baby-Step Giant-Step con tabella
precalcolata da 256 punti.

**3. Sigma Equality Link Proof (6 equazioni).** Il prover estrae sei blind
$(w_{lo}, w_{hi}, w_{r1}, w_{r2}, w_{k1}, w_{k2})$ e calcola:

$$T_{C,lo} = w_{lo}G + w_{r1}H, \quad T_{U1} = w_{k1}G, \quad T_{V1} = w_{lo}G + w_{k1}PK_{enc,i},$$
$$T_{C,hi} = w_{hi}G + w_{r2}H, \quad T_{U2} = w_{k2}G, \quad T_{V2} = w_{hi}G + w_{k2}PK_{enc,i}.$$

La challenge Fiat-Shamir $e \in \mathbb{Z}_{Q_{ec}}$ è derivata sul transcript completo
(inclusi $\mathrm{ID}_{inst}$, $ctx_{i,b}$, $PK_{enc,i}$, $C_{lo}$, $C_{hi}$,
$U_{lo}$, $V_{lo}$, $U_{hi}$, $V_{hi}$ e i sei impegni $T$); le risposte sono
$s_\bullet = (w_\bullet + e \cdot x_\bullet) \bmod Q_{ec}$.

### 3.3 Protocollo di round efimero, audit zero-trust e firme complete

Ogni battuta $b$ si articola in due fasi:

**Fase 1 (Annuncio Efimero).** Ogni client genera $(eph\_sk_{i,b}, eph\_PK_{i,b})$ e
firma $(b \parallel i \parallel \mathrm{prev\_sigillo}_{b-1} \parallel eph\_PK_{i,b})$
con $sk_{sign,i}$.

**Fase 2 (Contributo e Audit).** Ogni membro $i \in S$ di un gruppo di audit verifica
le firme degli annunci efimeri dei pari tramite le chiavi fissate $PK_{sign}$ e calcola:

$$K_{i,j,b} = \mathrm{ECDH}(eph\_sk_{i,b}, eph\_PK_{j,b})$$

derivandone le maschere $(s_{i,j}^{(v)}, s_{i,j}^{(r)})$ e
$P_{i,j} = s_{i,j}^{(v)}G + s_{i,j}^{(r)}H$ nel contesto comprensivo dell'hash della
configurazione di audit $H_{cfg}$.

Le maschere nette $(\Delta_i^{(v)}, \Delta_i^{(r)})$ e
$D_i = \sum_{j>i} P_{i,j} - \sum_{j<i} P_{j,i}$ soddisfano:

$$\sum_{i \in S} \Delta_i^{(v)} \equiv \sum_{i \in S} \Delta_i^{(r)} \equiv 0 \pmod{Q_{ec}}.$$

Il client cifra $(\tilde{v}_i, \tilde{r}_i) = (w_i v_i + \Delta_i^{(v)}, w_i r_i + \Delta_i^{(r)})$
verso $PK_{aud}$ con chiave derivata da $\mathrm{ECDH}(eph\_sk_{i,b}, PK_{aud})$
(HMAC-SHA512 + tag HMAC-SHA256).

**Firma Schnorr onnicomprensiva.** Il client firma con $sk_{sign,i}$ l'intero contributo,
incluso $H_{cfg}$, $eph\_PK_{i,b}$, i punti ElGamal, $C_i$ e l'hash canonico dell'intero
`audit_payload` ($D_i$, `p_map`, ciphertext e tag).

Alla chiusura della battuta, il Validatore verifica tutte le firme, le proof
e l'uguaglianza $P_{i,j} = P_{j,i}$; calcola il sigillo
$S_b = \mathrm{SHA\text{-}256}(\dots)$ e firma
$(\mathrm{ID}_{inst} \parallel b \parallel \mathrm{prev\_sigillo}_{b-1} \parallel S_b)$
con $sk_{val}$. Il pacchetto risultante include esplicitamente tutte le firme Schnorr
dei $M$ client.

### 3.4 Vincoli algebrici sulla configurazione dei gruppi di audit

Sia $W_{aud} \in \{-1,0,+1\}^{m \times M}$ la matrice dei pesi di tutti i gruppi associati
a un medesimo Auditor $PK_{aud}$, e sia $C_{att} \subseteq \{0,\dots,M-1\}$ l'insieme
degli indici con almeno un peso non nullo in $W_{aud}$. La funzione di validazione impone:

1. $|S_g| \ge 3$ e $w_{g,i} \in \{-1, +1\}$ per ogni gruppo $g$ e membro $i \in S_g$.
2. **Non-deducibilità diretta:** $\forall c \in C_{att},\; e_c \notin \mathrm{rowspace}_\mathbb{Q}(W_{aud})$.
3. **Resistenza a 1-collusione:** $\forall j \in C_{att},\; \forall c \in C_{att} \setminus \{j\},\; e'_c \notin \mathrm{rowspace}_\mathbb{Q}(W_{aud,-j})$.

Se `global_check=True`, si aggiunge la verifica **globale** sull'unione delle matrici di
tutti gli Auditor (contro collusione tra Auditor distinti).

Entrambe le verifiche sono eseguite mediante riduzione a scalini esatta su $\mathbb{Q}$
(`fractions.Fraction`), prevenendo qualunque attacco per sottrazione tra gruppi
sovrapposti (ad esempio $[1,1,1,0]$ e $[1,1,1,-1]$ sullo stesso Auditor).

### 3.5 Risoluzione delle dispute via DLEQ e sincronizzazione header

Se due contributi firmati validi presentano $P_{i,j} \ne P_{j,i}$, la battuta viene
abortita prima di modificare lo stato (`PairwiseDisputeError`). Il Validatore richiede
ad entrambi i nodi la chiave condivisa $K$ accompagnata da una prova **Chaum-Pedersen
DLEQ** ($\log_G(eph\_PK_i) = \log_{eph\_PK_j}(K)$).

La procedura `risolvi_disputa_pairwise` verifica preliminarmente le firme Schnorr
originali di entrambi i contributi e identifica crittograficamente il nodo che ha
firmato un $P_{i,j}$ difforme dal valore canonico derivato da $K$.

Per garantire continuità operativa anche quando un Auditor (o Client) salta una o più
battute, `sincronizza_da_headers` accetta una sequenza di header leggeri
$(b, \mathrm{prev\_sigillo}_{b-1}, S_b, \sigma_{val,b})$ verificandone continuità e
firma Schnorr del Validatore, mentre rigetta qualsiasi replay con
$b \le \mathrm{last\_verified\_battuta}$ (ammesso solo un `gid` distinto sul round
corrente per l'Auditor).

---

## 4. Analisi di sicurezza

### Teorema 4.1 (Impossibilità di forgiatura da parte di un Validatore disonesto)

Un Validatore disonesto $V^*$ che controlli $sk_{val}$ e conosca $PK_{sign}, PK_{enc}$
non può far accettare a un Client onesto $i$ o a un Auditor un valore $v'_i$ o una
configurazione di audit non sottoscritti da $sk_{sign,i}$, sotto la sicurezza EUF-CMA
delle firme Schnorr nel ROM.

**Dimostrazione.** Ogni Client e ogni Auditor mantengono localmente i vettori fissati
$(PK_{sign}, PK_{enc})$. La funzione `verifica_pubblica_battuta` controlla che il
pacchetto corrisponda a tali vettori e verifica la firma Schnorr di ciascuno degli $M$
slot sul messaggio canonico contenente
$(b, \mathrm{prev\_sigillo}, H_{cfg}, C_i, U, V, eph\_PK, H_{audit})$.
Un pacchetto forgiato da $V^*$ senza conoscere $sk_{sign,i}$ viola almeno una firma
Schnorr o tenta di alterare le chiavi registrate, venendo immediatamente respinto. □

### Teorema 4.2 (Collegamento cifrato–commitment e occultamento pause)

Sotto ECDLP su secp256k1 e DDH nel ROM, una prova valida garantisce che il valore
decifrabile da $sk_{enc,i}$ coincide con il valore committato
$v_i \in [0, 2^{32}-1]$ in $C_i$. Inoltre nessun avversario PPT esterno o Validatore
distingue $v_i = 0$ da $v_i \ne 0$.

**Dimostrazione.** Dalla special soundness della Sigma-OR Range Proof e dalla verifica
di Horner $C_{lo} + 2^{16}C_{hi} = C_i$, $(C_{lo}, C_{hi})$ committano a interi
$(v_{lo}, v_{hi}) \in [0, 65535]^2$. Dalla special soundness della Sigma Link Proof a
6 equazioni, i medesimi scalari $(v_{lo}, v_{hi})$ soddisfano
$V_{lo} - k_{lo}PK_{enc,i} = v_{lo}G$ e $V_{hi} - k_{hi}PK_{enc,i} = v_{hi}G$,
univocamente fissati da $U_{lo} = k_{lo}G$ e $U_{hi} = k_{hi}G$. La segretezza di
$v_i = 0$ discende dalla sicurezza IND-CPA di ElGamal sotto DDH, dall'hiding perfetto
di Pedersen e dalla proprietà SHVZK delle prove Sigma. □

### Teorema 4.3 (Forward Secrecy delle dispute e non-deducibilità in audit)

La risoluzione di una disputa sulla battuta abortita $b$ non compromette le maschere
pairwise di alcuna battuta finalizzata $b' \ne b$ né la chiave $sk_{enc,i}$.
Inoltre, per configurazioni approvate da `verifica_sicurezza_gruppi_audit`,
l'Auditor non apprende nessun singolo $v_i$ nemmeno con 1 colludente
(in presenza di `global_check=True`, la garanzia si estende a collusione tra Auditor).

**Dimostrazione.** La funzione `genera_prova_disputa` opera esclusivamente su
$eph\_sk_{i,b}$ di round non finalizzati (cancellati al completamento della battuta
e tracciati in `finalized_rounds`), e autentica il contributo peer con $PK_{sign}$,
impedendo l'uso di $sk_{enc,i}$ o di punti arbitrari ($U_{lo}$). Ogni $K_{i,j,b}$ di
round $b$ è indipendente da $K_{i,j,b'}$ per DDH su chiavi efimere fresche. Per
l'audit, la verifica $\tilde{v}_i G + \tilde{r}_i H = w_i C_i + D_i$ vincola ogni
quota (sotto ECDLP), mentre la condizione
$e'_c \notin \mathrm{rowspace}_\mathbb{Q}(W_{aud,-j})$ implica l'esistenza di un
vettore nullo non banale $z \in \ker(W_{aud,-j})$ con $z_c \ne 0$, rendendo $v_c$
indeterminato anche dopo aver fissato i valori di qualsiasi colludente $j$. □

### Teorema 4.4 (Coerenza pairwise nella verifica pubblica — P0.1)

`verifica_pubblica_battuta` rifiuta pacchetti in cui, per qualche gruppo $g$ e qualche
coppia $(i,j)$, $P_{i,j} \ne P_{j,i}$ oppure
$D_i \ne \sum_{j>i} P_{i,j} - \sum_{j<i} P_{j,i}$.

**Dimostrazione.** `_verifica_coerenza_audit` itera su tutti i gruppi e tutte le coppie
$(i,j) \in S_g^2$, verifica $P_{i,j} = P_{j,i}$ e ricalcola $D_i$ dalla `p_map`;
qualunque discrepanza determina `return False`. □

### Teorema 4.5 (Non-accettazione di Schnorr degenere — P0.3)

`schnorr_verify` rifiuta la coppia $(R, s)$ con $s = 0$ e $R = -e \cdot PK$,
caso in cui `ec_mul_G(s)` e `ec_add(R, ec_mul(e, pk))` sono entrambi $\mathcal{O}$.

**Dimostrazione.** Il codice verifica esplicitamente
`if lhs is None or rhs is None: return False` prima del confronto. □

---

## 5. Validazione sperimentale

La suite avversariale integrata in `enigma_v9_2_best.py` ($M = 6$ attori: tre
produttori, trasportatore, confezionatore, retailer; due Auditor indipendenti per somma
produttori e conservazione economica) è stata eseguita in puro Python senza librerie C
esterne. La suite include:

- `self_test()` delle primitive (~0.5 s).
- Happy path su due battute con valori realistici e pause ($v_i = 0$).
- Liveness: Auditor che salta B1 sincronizza via header e verifica B2, respingendo il
  replay di B1.
- Attacco #1: Validatore disonesto + swap `registered_sign_pks` — bloccato.
- Attacco #2: gruppo audit con $|S| < 3$ — bloccato.
- Attacco #3: gruppi sovrapposti sullo stesso Auditor — bloccato.
- Attacco #4: disputa con `p_map` falsificato — bloccato e attribuito via DLEQ.
- Attacco #5: `genera_prova_disputa` su battuta finalizzata o con $U_{lo}$ iniettato —
  bloccato.
- Forward Secrecy: chiavi efimere cancellate; `K` di disputa non ricava `p_map` di B1.
- P0.1: pairwise mismatch iniettato in pacchetto B1 → rifiutato.
- P0.2: `finalized_rounds` popolato, `ephemeral_dh` svuotato.
- P0.3: Schnorr degenere rifiutato.
- P0.5: `global_check=True` rileva collusione cross-auditor; configurazione sicura
  accettata.
- P1.1: batch Schnorr accetta valide, rifiuta tampered.
- Stabilità: input malformati (`gruppi_audit=None`, `battuta=True`, `sigillo` non-str,
  `audit_payload=None`, `instance_id=None`) gestiti senza eccezioni non controllate.

Tempo di esecuzione atteso su Colab: **~47 s**.

> **Nota:** la suite verifica la correttezza funzionale e copre gli attacchi noti.
> Non sostituisce un audit crittografico indipendente di terze parti.

---

## 6. Limiti operativi e lavoro futuro

Restano tre aspetti da considerare per un deployment in produzione:

1. **Banda e latenza delle range proof.** La Sigma-OR a 32 bit produce $32 \times 5$
   group elements per client per battuta; è il costo dominante. La sostituzione con
   *Bulletproofs* (~12 group elements) ridurrebbe di ~13× banda e ~8× tempo, al prezzo
   di un binding C (`libsecp256k1` / `bulletproofs` Rust) e di una re-verifica formale.
2. **Assenza di tolleranza a dropout in-round.** Un partecipante che non risponde
   richiede l'esclusione e la ripetizione della fase efimera. Una variante
   Bonawitz-style con Shamir secret sharing sulle maschere pairwise è possibile ma
   richiede modifiche di protocollo.
3. **Collusione tra Auditor.** `global_check=True` chiude il vettore entro la stessa
   unione di matrici; in assenza di `global_check`, il threat model assume che Auditor
   con $PK_{aud}$ diverse non colludano. Da documentare esplicitamente in fase di
   configurazione.

**Prossimi passi suggeriti (in ordine di priorità):**

- Rotazione delle chiavi Auditor con `epoch` esplicito nel `ctx_bytes`.
- Audit config co-firmata dai client (blocca equivocation del Validatore sulla
  configurazione).
- Gossip dei sigilli firmati tra client (blocca equivocation del Validatore sui
  pacchetti).

---

## 7. Changelog rispetto a V9.0

**V9.0** — Specifica crittografica e implementazione `enigma_v9_0.py`.

**V9.1** — Sei correzioni emerse dall'analisi statica avversariale:

| ID | Correzione | Impatto |
|---|---|---|
| P0.1 | `_verifica_coerenza_audit` in `verifica_pubblica_battuta` | Chiude gap di specifica: client e auditor verificano pairwise+$D_i$ |
| P0.2 | `finalized_rounds` + cancellazione eph keys | Forward Secrecy reale anche con client che saltano verifiche |
| P0.3 | `schnorr_verify` rifiuta `None == None` | Correttezza formale su casi degeneri |
| P0.4 | Range proof: rigenerazione `r_k` se `bits[k]=0` | Robustezza: evita crash su `C_k = \mathcal{O}` |
| P0.5 | `global_check` opzionale in `verifica_sicurezza_gruppi_audit` | Chiude collusione cross-auditor se attivato |
| P1.1 | `schnorr_batch_verify` | Utilità di verifica batch (probabilisticamente sound) |

**V9.2** — Difese in profondità e stabilità:

- Normalizzazione `gruppi_audit: None -> {}` in tutti i punti di ingresso.
- Type check strict in `verifica_header`: rifiuta `battuta` booleana, `instance_id`
  non-bytes, `sigillo` non-stringa.
- Validazione struttura `audit_payload` (`dict`, `p_map dict`, `D_i` punto valido)
  al ricevimento.
- `audit_cfg_hash` validato come `bytes` di 64 hex char prima di `bytes.fromhex`.
- `self_test()` richiamabile: verifica primitiva in ~0.5 s.
- Test di stabilità (input malformati) nella suite.

La specifica crittografica è **invariata** rispetto a V9.0; V9.1 e V9.2 aggiungono
solo difese in profondità e correzioni di robustezza.

---

## 8. Riferimenti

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

*Fine del documento.*