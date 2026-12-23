# DeleMAS in locale con Docker Compose

L'intero PoC si avvia con Docker. L'unico prerequisito è **Docker** (su Windows:
Docker Desktop). Vale anche come documento di consegna per chi lavora sul codice,
inclusa una sessione di Claude Code avviata in locale.

## Avvio

Dalla cartella della repository:

```bash
cp .env.example .env
```

Apri `.env` e scegli la password dell'Engineer (`ENGINEER_PASSWORD`, almeno 8
caratteri) e il tuo account GitHub (`GITHUB_OWNER`), l'unico da cui la console
importa repository. Facoltativo: `INITIAL_REPOSITORY_URL`
(`https://github.com/<account>/<nome>`, ed eventualmente `INITIAL_REPOSITORY_SHA`)
fa importare quella repository una sola volta, alla creazione dell'installazione
(vedi [Repository iniziale facoltativa](#repository-iniziale-facoltativa)). Il
file resta sul tuo computer: è escluso da Git.

```bash
docker compose up -d --build
```

La prima volta scarica le immagini e compila i moduli Rust: servono diversi
minuti. Le volte successive l'avvio è rapido. Poi apri
**http://127.0.0.1:8700** e accedi con `engineer` e la password scelta.

Altri comandi utili:

| Comando | Effetto |
|---|---|
| `docker compose ps -a` | stato dei servizi (i servizi di preparazione risultano `Exited (0)` quando hanno finito bene) |
| `docker compose logs -f app` | log della console |
| `docker compose logs gitea-bootstrap trust-bootstrap` | log della preparazione |
| `docker compose down` poi `docker compose up -d` | **riavvio corretto** (anche dopo aver riacceso il PC): ferma tutto e riparte da capo mantenendo i dati di Gitea |
| `docker compose down` | rimuove i container, mantiene i volumi (dati e configurazione) |
| `docker compose down -v` | **cancella tutto**, compresi Gitea, chiavi e configurazione |

### Repository iniziale facoltativa

Nessuna repository è obbligatoria: le repository si importano dalla console e
restano finché l'Engineer non le cancella. `INITIAL_REPOSITORY_URL` (con
l'eventuale `INITIAL_REPOSITORY_SHA`) serve solo a importarne una
automaticamente **una volta, alla creazione dell'installazione**:

- viene letta solo quando il volume `config` è nuovo; cambiarla dopo non ha
  effetto (il servizio `setup` lo segnala nel log);
- `gitea-bootstrap` tenta l'import una sola volta e registra l'esito in
  `/config/initial-repository.json` (`imported`, `import_failed`,
  `not_configured` oppure `existing_installation`); ai riavvii successivi non
  importa, non verifica e non modifica alcuna repository, quindi una
  repository cancellata dalla console non ricompare;
- se GitHub non è raggiungibile, la sorgente non esiste più o il commit fissato
  non corrisponde, l'import è saltato, l'eventuale copia parziale è rimossa e la
  console parte comunque (avviso nel log). Se invece non si riesce a proteggere
  la repository importata (branch protetto, collaboratori Gateway e Runner), la
  preparazione si ferma e ritenta al riavvio: la console non parte mai con una
  repository non protetta;
- le installazioni create prima di questa regola (preparazione di Gitea già
  completata, quindi `/config/gitea.env` presente) sono registrate come
  `existing_installation` senza import: le repository presenti restano come
  sono e quelle cancellate non vengono ricreate. Configurazione, chiavi, dati di
  Gitea e storico delle sessioni non vengono toccati.

Controllo in sola lettura (non stampa password):

```bash
docker compose logs gitea-bootstrap | grep -iE "initial repository|importing"
docker compose run --rm --no-deps --entrypoint cat gitea-bootstrap /config/initial-repository.json
```

### Scritture atomiche (Fase W)

Sono **attive per default**: quando uno specialista deve modificare o creare più
file nello stesso passo, l'Orchestrator può delegare un solo Task write-set
(da 2 a 8 scritture): una sola VP, un controllo OPA per ogni file e un unico
commit pubblicato in modo atomico (tutti i file o nessuno). Per tornare al
percorso a scrittura singola aggiungi `DELEMAS_BATCH_WRITES=0` al file `.env`
e riavvia (`docker compose down`, poi `docker compose up -d`). Dettagli:
`docs/WRITE_SET_DESIGN.md`.

Allo stesso modo le **letture in batch** (Fase R: una sola VP per tutte le
letture firmate di un Task) sono attive per default; `DELEMAS_BATCH_READS=0`
nel file `.env` torna alle letture singole.

### Sessioni simulate gratuite (senza IA)

Il deployment predefinito offre solo sessioni con modelli reali. Per offrire
anche le sessioni "Simulated (no AI)", che percorrono tutta la catena di
autorizzazione con agenti scriptati e deterministici, si avvia con l'override
facoltativo:

```bash
docker compose -f compose.yaml -f deploy/compose.scripted.yaml up -d --build
```

e si usano le stesse opzioni `-f` in tutti i comandi successivi (`ps`, `logs`,
`down`). Il file inoltra anche le opzioni di validazione dei modelli scriptati
(`docs/OPTIMIZATIONS.md`). Il test di accettazione passo per passo è in
`docs/ACCEPTANCE_TESTING.md`.

### Ottimizzazioni opzionali e diagnostica

Disattivate per default (comportamento originale). Si attivano aggiungendo la
variabile al file `.env` e riavviando lo stack:

| Variabile | Effetto |
|---|---|
| `DELEMAS_DID_RESOLVER=persistent` | un solo servizio di risoluzione DID, supervisionato, su socket privato con token; nessuna cache |
| `DELEMAS_EVM_RECEIPT_POLL_MS=250` | intervallo di polling delle ricevute EVM (50–7000 ms); tutti i controlli invariati |
| `DELEMAS_MCP_LIFECYCLE=session` | un worker MCP privato per wallet e sessione invece di uno per operazione |
| `DELEMAS_A2A_POLL_INITIAL_MS`, `DELEMAS_A2A_POLL_MAX_MS` | polling A2A dell'Orchestrator (entrambe, 50 ≤ iniziale ≤ massimo ≤ 5000) |
| `DELEMAS_AUTH_TIMING=1`, `DELEMAS_EXPERIMENT_TIMING=1` | righe di misura (nessun segreto, nessun effetto sulle decisioni) |

Un valore non valido impedisce l'avvio. Dettagli, limiti e compromessi:
`docs/OPTIMIZATIONS.md`.

### Passaggio da `delegation` a DeleMAS (03/12/2026)

Il progetto Compose si chiama ora `delemas`: immagini, container, reti e volumi
hanno il prefisso `delemas-` invece di `delegation-`. Al primo avvio i volumi
nuovi sono vuoti. Per conservare repository Gitea, chiavi, configurazione,
sessioni e profili dell'app di prova, copia i dati dai volumi vecchi **una
sola volta**, prima di avviare DeleMAS. Il primo comando ferma le anteprime
di staging create dalla versione precedente: il deployer di DeleMAS riconosce
solo i container `delemas-staging-*` e `delemas-preview-*` e ricrea le
anteprime al primo ciclo di riconciliazione.

```bash
docker ps -aq --filter name=^delegation-staging- --filter name=^delegation-preview- | xargs -r docker rm -f
```

```bash
docker compose -p delegation down
```

```bash
for v in config state staging gitea-data; do docker volume create delemas-$v; docker run --rm -v delegation-$v:/from:ro -v delemas-$v:/to alpine sh -c 'cp -a /from/. /to/'; done
```

```bash
docker compose up -d --build
```

Le variabili `DELEGATION_*` già presenti nel `.env` (per esempio
`DELEGATION_BATCH_WRITES`) restano accettate; i nomi nuovi sono `DELEMAS_*`.
Quando DeleMAS funziona, i volumi e le immagini `delegation-*` si possono
eliminare (`docker volume rm …`, `docker image rm …`): è un'operazione
irreversibile.

## Architettura (tappa 1)

```
docker compose up
 │
 ├─ preparazione (una volta per avvio, poi terminano)
 │   ├─ setup            genera la configurazione privata nel volume "config"
 │   │                   (password di servizio casuali, login Engineer da .env)
 │   ├─ gitea-users      crea gli account Gitea (admin, gateway, runner,
 │   │                   staging-deployer)
 │   ├─ gitea-bootstrap  crea l'organizzazione e i token di servizio; solo
 │   │                   alla creazione dell'installazione, se è impostata
 │   │                   INITIAL_REPOSITORY_URL, importa quella repository
 │   │                   (al commit fissato, se indicato), protegge il branch
 │   │                   predefinito e assegna i permessi
 │   └─ trust-bootstrap  registra i contratti DID/Trust/Issuer su Anvil
 │
 ├─ infrastruttura
 │   ├─ gitea   127.0.0.1:3000   repository su cui lavorano gli agenti
 │   ├─ opa     127.0.0.1:8181   motore delle policy
 │   └─ anvil   127.0.0.1:8545   blockchain locale
 │
 ├─ app        127.0.0.1:8700    console dell'Engineer; per ogni sessione:
 │                               Gateway, Review Host, Orchestrator e agenti
 │                               Backend/Frontend/Documentation/Data/DevOps/Test
 │                               (A2A su loopback)
 ├─ runner     (solo rete interna) esegue i test in container Docker usa e getta
 └─ staging    (solo rete interna) dopo ogni merge su main costruisce quel commit
                                 e lo pubblica su 127.0.0.1:8801 (una porta per
                                 repository, da 8801 in su): "Open app";
                                 la Draft PR aperta dagli agenti va su
                                 127.0.0.1:8901 e seguenti: "Preview the PR"
```

`runner` e `staging` sono gli unici servizi con il socket Docker (equivale a
root sull'host: compromesso dichiarato della tappa 1).

Tutte le porte sono pubblicate solo su `127.0.0.1`: non sono raggiungibili da
altri computer della rete.

Immagini:

- `delemas-chain` (da `deploy/Dockerfile`, target `chain`): Foundry 1.8.4 e
  `solc` 0.8.24 dalle release ufficiali, verificati con SHA-256; contratti
  compilati durante la build. Usata da `anvil` e `trust-bootstrap`.
- `delemas-app` (target `app`): Node 22.15, dipendenze npm bloccate dai
  lockfile e i due moduli Rust nativi (emissione dell'Engineer, verifica del
  Gateway) compilati con Rust 1.99 e `Cargo.lock` bloccati.
- `gitea/gitea:28.0.0` e `openpolicyagent/opa:1.21.1` da Docker Hub.

Dati persistenti (volumi Docker): `delemas-config` (configurazione privata),
`delemas-gitea-data` (repository Gitea), `delemas-state` (policy e
richieste salvate dalla console), `delemas-staging` (profili dell'app di
prova e stato dei deploy). Anvil invece riparte da zero a ogni avvio e
`trust-bootstrap` registra di nuovo i contratti. **Blockchain e app vanno
sempre riavviate insieme**: all'avvio il core Rust dell'Engineer genera nuove
chiavi per gli accumulatori e registra le identità degli 8 ruoli (Engineer,
Orchestrator, Backend, Frontend, Documentation, Data, DevOps, Test) su una
catena pulita, ciascuno con il proprio wallet. Per questo `anvil`
e `app` non ripartono da soli: usa sempre `docker compose down` seguito da
`docker compose up -d`.

## Cosa fa oggi la console

La console di DeleMAS (interfaccia in inglese dal 03/12/2026) è una sola
pagina principale più una pagina per ogni sessione:

| Dove | Cosa c'è |
|---|---|
| Accesso | Password con hash scrypt, cookie `HttpOnly`/`SameSite=Strict`, blocco dopo 5 tentativi |
| Home · Repository | Tabella delle repository (selezione con un clic, cestino per eliminarle da Gitea) e import **solo dal tuo account GitHub** (`GITHUB_OWNER` nel file `.env`; per le repository private un `GITHUB_TOKEN` di sola lettura, che resta nel server), con protezione del branch principale |
| Home · Configura policy | Popup con le regole pubblicate su OPA e applicate dal Gateway (branch protetti, percorsi non modificabili, Draft PR consentita) e il profilo dei test del Runner in JSON. Il branch di lavoro `feature/<sessione>` è fisso |
| Home · Prompt | Campo di testo in stile chat per il requisito in linguaggio naturale. Le sessioni usano Gemini: inviare il prompt avvia la sessione, con i limiti di chiamate e token |
| Home · App (main) | Pulsante **Open app ↗**: la versione di `main` pubblicata dal servizio di staging, con il commit attivo (`main @ abc1234`) e, durante un aggiornamento, "Building the new version…". Si aggiorna da solo ogni 5 secondi. Per una repository nuova la console legge i suoi file e mostra **Publish app** se trova un'interfaccia web (un clic per confermare la proposta) oppure **No user interface** (libreria, programma a riga di comando, solo API), con il motivo passando il mouse |
| Home · Configura → App di prova | Come costruire e avviare l'app della repository: immagine Docker, comando di build, comando di avvio, porta. La console lo propone leggendo i file della repository; l'Engineer lo conferma. Non fa parte dei permessi degli agenti né della firma |
| Home · Sessioni recenti | Elenco delle sessioni con stato e numero della Draft PR. Le vecchie si archiviano (non si cancellano) con `docker compose exec app node poc/engineer-console/scripts/archive-sessions.mjs --keep 2` |
| Pagina della sessione | Avanzamento (Planning → Approvazione → Esecuzione → Test → Draft PR), attività in tempo reale (cronologia e decisioni del Gateway), popup di approvazione dei permessi con firma Ed25519 (con l'avviso se il profilo dei test è cambiato dall'ultima approvazione), scheda della Draft PR con il pulsante **Preview the PR ↗**, riepilogo, chiamate a Gemini, pulsante di stop |
| Impostazioni (ingranaggio) | Stato dell'ambiente: Gitea, OPA, Anvil, contratti, moduli Rust, core dell'Engineer e verificatore del Gateway. Il pallino sull'ingranaggio è verde quando è tutto pronto |

Il profilo dei test (immagine Docker, fasi, cartelle dei test) si modifica in
**Configure policy**, come JSON. Se la repository dichiara il proprio profilo in
`.github/test-profile.json` (accanto alla sua CI; `.github/` è vietato agli agenti)
la console parte da quello, altrimenti dal modello npm (`npm ci`, `npm test`, test
in `test/` o `tests/`). Il server lo valida e la sua impronta entra in ciò che
l'Engineer firma.

### Come funziona una sessione

1. **Planning.** La console pubblica la policy della repository su OPA, prende
   l'elenco dei percorsi alla commit fissata e avvia nel container un Gateway
   (verifica Rust della VP + OPA + Gitea). Il core Rust dell'Engineer emette una
   **Root preliminare di sola lettura**; il Planner legge i file solo tramite il
   Gateway e restituisce una proposta di permessi (operazione + ResourceURI sul
   branch `feature/<sessione>`), salvata come checkpoint firmato.
   Il Planner è Gemini (a pagamento, serve `GEMINI_API_KEY` nel file `.env`).
   La modalità gratuita senza IA descritta sotto si attiva solo con l'override
   `deploy/compose.scripted.yaml` (vedi "Sessioni simulate gratuite").
2. **Revisione.** Nella finestra "Approve these permissions?" puoi solo
   **togliere** permessi, mai aggiungerne. Per firmare reinserisci la password:
   la console la passa al server di approvazione canonico della sessione
   (`engineer-approval-server.mjs`, solo su loopback), che verifica l'hash
   scrypt, firma il sottoinsieme con la chiave Ed25519 dell'Engineer e salva la
   ricevuta. "Reject the proposal" revoca la Root preliminare senza emettere nulla.
3. **Esecuzione** (parte da sola dopo la firma). Il Review Host rilegge e
   verifica la ricevuta, revoca la Root preliminare ed emette la **Root
   operativa** con i soli permessi firmati; la sua durata non supera quella
   dell'approvazione (30 minuti dalla firma) e "Stop and revoke" la revoca subito.
   L'Orchestrator lavora **un Task alla volta**, con un flusso uguale per
   qualsiasi requisito: (1) crea il branch; (2) Backend e Frontend modificano i
   file dell'applicazione, un Task per file; (3) l'agente **Test legge** i file
   dell'applicazione modificati (un Task di sola lettura per file, solo tra
   quelli firmati dall'Engineer; al massimo 8 letture "osservate" per
   sessione); (4) il Test **scrive i test** per il comportamento nuovo (solo
   file di test); (5) esegue i test del progetto. Ogni Task ha una **Child DC**
   propria e ogni operazione passa dal Gateway: VP verificata dal core Rust,
   decisione di OPA, HEAD di Gitea controllata. I test girano nel servizio
   `runner`, in un container usa e getta. La **Draft PR** si crea solo se
   **tutte le fasi dei test del progetto** passano sul commit finale (non c'è
   più una suite di accettazione separata). A fine esecuzione la Root viene
   revocata.
   Nella cronologia della sessione ogni Task appare come "Orchestrator assegna
   un Task a …", seguito dalle operazioni dell'agente; dopo un FAIL dei test
   compare "Orchestrator riassegna a …".
   - *Simulato* (solo test e sandbox): gli agenti non usano IA. Ogni file approvato riceve solo un
     commento marcato `SIMULATA`: si vede tutta la catena di autorizzazione su
     un diff reale. Il requisito non è implementato; se i test del progetto
     passano nasce comunque una Draft PR etichettata `[SIMULATA]`.
   - *Gemini*: gli agenti scrivono il codice; la PR nasce solo se i test passano.

### Prova con un modello reale (a pagamento)

Sul branch di confronto il composer offre anche Claude (Sonnet 5.6, Sonnet 5.5,
Opus 5.5, Haiku 5.5): imposta `ANTHROPIC_API_KEY` nel file `.env` (chiave della Claude
Console, non un abbonamento claude.ai) e scegli il modello prima del Planning.
Dettagli in [`MODEL_PROVIDERS.md`](MODEL_PROVIDERS.md). La procedura sotto vale
per Gemini; per Claude è la stessa con la chiave Anthropic.

#### Gemini

1. Nel file `.env` imposta `GEMINI_API_KEY=` con la tua chiave (mai in chat né
   in Git) e, se vuoi, `GEMINI_MODEL=` (predefinito `gemini-3.8-flash`). Poi
   `docker compose down`, `docker compose build`, `docker compose up -d`.
   La chiave arriva solo al servizio `app`.
2. Nel Planning scegli **Gemini** e spunta il consenso ai costi. Prima di tutto
   la console fa un **controllo gratuito** (sola lettura, nessun token) di
   chiave e modello: se Google li rifiuta, la sessione si ferma subito.
3. Limiti di sicurezza (gli stessi del codice canonico): chiamate e token per
   fase e per ruolo, al massimo **160 chiamate e 1.250.000 token riportati
   per sessione**; ogni risposta troncata, bloccata o fuori budget viene
   scartata e la Root revocata. **Non è un tetto in euro**: Google può
   addebitare anche chiamate scartate o fallite, quindi imposta un limite di
   spesa nel progetto Google.
4. Diagnostica: nella sessione la tabella **"Model calls"** mostra per
   ogni chiamata fase/ruolo, durata, token, motivo di fine, strumenti usati e
   un estratto della risposta, oppure l'errore esatto di Google (la chiave è
   sempre oscurata). Gli errori compaiono anche nella Cronologia e nella
   banner in cima alla pagina della sessione.

Limiti attuali, dichiarati:

- la chiave Ed25519 dell'Engineer è conservata dal container `app` (volume
  `config`) e sbloccata dalla password: è una firma *autenticata dalla
  password*, non da un dispositivo personale dell'Engineer;
- branch principale `main` e prefisso `feature/` sono ancora fissi nel codice
  canonico (il popup della policy non permette altri prefissi);
- dopo un riavvio dell'app le sessioni precedenti risultano "Non più attive",
  perché la blockchain locale riparte da zero;
- il Runner esegue le fasi del profilo dei test della repository (modello npm:
  `npm ci`, `npm test`, se non lo cambi in Configura policy) e il Test scrive
  solo nelle cartelle di test del profilo;
- il servizio `runner` ha il socket Docker dell'host, che equivale a privilegi
  di root sull'host: è isolato nella rete interna, conosce solo un token Gitea
  di sola lettura e accetta richieste solo dal Gateway (token privato). I
  container di test hanno rete (servono `npm ci` e Playwright);
- il primo `run_tests` scarica dipendenze e browser: può richiedere vari minuti.

### Il team di agenti

Oltre a Backend, Frontend e Test ci sono **Documentation** (README e
documentazione), **Data** (file di dati, seed, schemi, migrazioni) e **DevOps**
(Dockerfile, CI, configurazione di build). Ognuno ha la sua identità sulla
blockchain, il suo wallet e la sua Agent Card. L'Orchestrator vede la
specializzazione di ciascuno e assegna ogni file all'agente adatto,
coinvolgendo solo quelli che servono: per una web app con solo codice server e
interfaccia bastano Backend, Frontend e Test.

Per vederli al lavoro ci sono due progetti di esempio, ciascuno nella sua
repository GitHub: **delemas-demo-campus-library**
(https://github.com/DarkGh0st03/delemas-demo-campus-library), una piccola web app
con dati, README e Dockerfile, e **delemas-demo-unit-convert**
(https://github.com/DarkGh0st03/delemas-demo-unit-convert), una libreria senza
interfaccia. La IAM Console è in **delemas-demo-iam-console**
(https://github.com/DarkGh0st03/delemas-demo-iam-console). Si importano dalla
console come le altre. Requisiti da provare su delemas-demo-campus-library:

- *Ogni libro deve avere un genere: aggiungilo ai dati, filtra i libri per
  genere nell'API (parametro `genre`), aggiungi un menu a tendina nella
  pagina e documenta il filtro nel README* → Data, Backend, Frontend,
  Documentation, Test.
- *Rendi configurabile il numero massimo di risultati dell'API con la
  variabile `MAX_RESULTS` (predefinito 50), impostala nel Dockerfile e
  documentala nel README* → Backend, DevOps, Documentation, Test.

### App di prova (staging): vedere il risultato dopo il merge

Come in un sistema reale, la console non pubblica nulla da sola: c'è una
piccola pipeline di deploy, il servizio `staging`. Ogni 5 secondi controlla il
`main` di ogni repository con l'app di prova attiva. Quando cambia (cioè dopo
che **tu** hai fatto il merge di una PR in Gitea):

1. scarica da Gitea l'archivio di quel commit esatto (account `staging-deployer`,
   sola lettura su tutte le repository dell'organizzazione);
2. esegue il comando di build in un container usa e getta e ne fa un'immagine
   `delemas-staging/<repository>:<commit>`;
3. sostituisce il container dell'app (`delemas-staging-<repository>`), sulla
   rete separata `delemas-staging`: niente token, nessun accesso a Gitea, OPA
   o console; porta pubblicata solo su `127.0.0.1`;
4. aspetta che l'app risponda. Se la nuova versione non parte rimette quella
   precedente; se la build fallisce la versione attiva non viene toccata.
   L'errore (con le ultime righe del log) compare passando il mouse sullo stato
   nella home e nella finestra Configura; "Save staging app" riprova.

La prima build di un'app Node richiede qualche minuto (`npm ci`); le
successive circa un minuto. La dimostrazione completa diventa: **Open app** →
scrivi il requisito → approvi i permessi → gli agenti aprono la Draft PR → fai
il merge in Gitea → dopo poco la home mostra il nuovo commit → ricarichi l'app
e vedi la funzione nuova.

### Anteprima della Draft PR: guardare il risultato prima del merge

I test automatici dicono se il codice funziona, non se *si vede bene*. Per
questo, come le "preview deployment" dei sistemi reali (Vercel, Netlify,
GitLab Review Apps), lo staging pubblica anche la Draft PR aperta dagli
agenti, così l'Engineer la guarda **prima** di decidere il merge:

1. quando la sessione apre la Draft PR, la console chiede allo staging
   un'anteprima di quella PR (una per repository: vale la più recente);
2. lo staging legge da Gitea lo stato della PR e il commit in testa al branch,
   lo costruisce con lo stesso profilo dell'app di prova e lo avvia in
   `delemas-preview-<repository>` sulla stessa rete isolata, senza token,
   su `127.0.0.1:8901` e seguenti;
3. nella scheda della Draft PR compare **Preview the PR ↗** (o lo stato
   della build, con l'errore passando il mouse);
4. quando fai il merge o chiudi la PR, l'anteprima viene rimossa; dopo il
   merge "Open app" mostra la nuova versione di `main`.

L'anteprima esegue codice scritto dagli agenti, quindi ha le stesse restrizioni
dell'app di prova; non concede nulla: il merge resta una tua decisione.
Serve che la repository abbia l'app di prova attiva.

Per leggere le PR, il team `staging-deploy` ha la sola lettura su codice
(`repo.code`) e pull request (`repo.pulls`). Il servizio `gitea-bootstrap`
controlla questo permesso a ogni avvio: lo crea nelle installazioni nuove, lo
aggiunge in quelle esistenti e non modifica nulla se è già presente (anche se
aggiunto a mano). Il team vale per tutte le repository dell'organizzazione
locale, così quelle importate dopo non richiedono altri passi; l'unico membro è
`staging-deployer`. Gli agenti, il Gateway e il Runner usano altri account, che
non cambiano.

Comandi utili:

```bash
docker compose logs -f staging
```

`docker compose down` ferma anche i container delle app (le immagini restano,
quindi al riavvio l'ultima versione riparte senza nuova build).

## Sviluppi futuri

- Gateway, Orchestrator e agenti in container separati con reti isolate, così
  gli agenti non possono raggiungere Gitea se non tramite il Gateway (oggi
  condividono il processo `app`).

## Problemi frequenti

- **Accesso a Gitea** (http://127.0.0.1:3000): le repository sono private;
  l'account amministratore locale è generato al primo avvio e si legge con
  `docker compose exec app sh -c 'grep -E "^GITEA_ADMIN_(USER|PASSWORD)=" /config/local.env'`
  (da tenere sul proprio computer).
- **Errori di certificato durante la build** (`SELF_SIGNED_CERT_IN_CHAIN`):
  la rete ispeziona il traffico TLS. Vedi "Behind a TLS-intercepting proxy"
  nel README (secret di build `extra_ca`, file `proxy-ca.pem` nella radice
  del repository). Il certificato serve solo alla build: l'importazione da
  GitHub richiede una rete in cui i container raggiungono GitHub senza
  ispezione TLS (altrimenti la console mostra "GitHub is unreachable from
  the container").
- **Porta già in uso** (3000, 8181, 8545, 8700 o 8801): un altro programma la occupa,
  ad esempio un altro Gitea. Fermalo, oppure cambia la porta a sinistra nella
  riga `ports` del servizio in `compose.yaml`.
- **`ENGINEER_PASSWORD` mancante**: non hai creato `.env` da `.env.example`.
- **"Gemini was temporarily unavailable (HTTP 503 UNAVAILABLE) after 3
  automatic retries"**: Google era sovraccarico. La stessa richiesta è stata
  ripetuta tre volte (dopo 2, 4 e 8 s) senza ripetere altro; la sessione si
  è poi fermata in modo controllato (Root revocato, nessuna Draft PR). Avvia
  una nuova sessione più tardi. Quota esaurita, chiave rifiutata o richiesta
  non valida non vengono ripetute e sono indicate con la loro causa.
- **Un servizio di preparazione è `Exited (1)`**: guarda il suo log con
  `docker compose logs <nome>`. Rilanciare `docker compose up -d` è sicuro: la
  preparazione riusa ciò che esiste.

## Sviluppo senza Docker (facoltativo)

Per eseguire i test del codice direttamente su Linux/WSL:
`bash poc/scripts/local-prepare.sh` (dipendenze e moduli Rust) e
`npm --prefix poc run console:test`.

## Regole per chi lavora sul codice (anche Claude Code locale)

- Nessuna chiamata Gemini a pagamento senza consenso esplicito dello studente.
- Nessun merge automatico su `main`; il merge resta una decisione umana.
- Non indebolire le verifiche di Root, Child DC, VP, Gateway e OPA per far
  passare un test.
- Non esporre le chiavi (Gemini, Engineer, Gitea) agli agenti o al codice generato.
- Non committare `.env`, `poc/infra/.env`, `poc/infra/runtime/` (creati dallo
  sviluppo senza Docker) né i moduli `.node` compilati (sono già esclusi da Git).
- `main` è l'unico branch di riferimento: le modifiche passano da un branch di
  lavoro, dalla CI obbligatoria (Node, OPA, Rust) e da una revisione umana.
