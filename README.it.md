# Antiware iOS Triage

Antiware iOS Triage è uno strumento open source e offline per il triage basato su evidenze di artefatti iPhone e iPad. Esamina backup locali, backup già decifrati, output JSON di Mobile Verification Toolkit (MVT), esportazioni di log e contenitori ZIP; correla le osservazioni con regole locali o con il sottoinsieme STIX2 compatibile con MVT; produce un report JSON spiegabile e una dashboard HTML locale autonoma.

> **Importante:** questo progetto non può dimostrare che un dispositivo sia pulito o sicuro. “Nessun indicatore noto è stato rilevato negli artefatti analizzati” significa soltanto che le regole fornite non hanno trovato corrispondenze nei dati disponibili alla scansione.

Il flusso è progettato in modo indipendente come triage guidato di sicurezza mobile: preparare le evidenze, verificare la copertura, analizzare, comprendere ogni finding e scegliere un’azione proporzionata. Il progetto non è affiliato ad alcun prodotto commerciale e non ne copia marchio o interfaccia.

## A cosa serve

L’architettura di sicurezza di iOS rende poco comuni i classici virus autoreplicanti, ma spyware mirato, profili malevoli, canali di distribuzione non sicuri e catene di exploit restano rischi concreti. Uno scanner desktop non può ispezionare il kernel iOS in esecuzione né tutte le sorgenti protette. Antiware svolge quindi un compito più ristretto e verificabile:

- preserva e analizza artefatti esportati senza eseguirli;
- confronta domini, URL, hash, percorsi, bundle ID e altri valori supportati con regole attribuibili;
- importa output MVT e i pattern STIX2 a singolo valore documentati da MVT;
- distingue i **finding di indicatori** dalle **osservazioni di postura** a confidenza inferiore;
- spiega perché un record ha prodotto una corrispondenza, che cosa è stato esaminato e quale passo fare dopo;
- mantiene evidenze e report sul computer locale, senza telemetria né upload automatici.

È uno strumento difensivo di triage, non un framework di exploit, un agente EDR, un monitor live del dispositivo o un sostituto di un esame forense qualificato.

## Input supportati

Il contratto v0.x è basato su file:

- directory di backup iOS in stile Finder/iTunes, non cifrate o già decifrate;
- directory contenenti risultati JSON di MVT;
- esportazioni di log, plist, JSON, testo, CSV e artefatti SQLite (solo matching limitato su byte/stringhe, salvo l'adapter fisso e read-only per `Manifest.db`);
- membri limitati di archivi ZIP classici, analizzati singolarmente. La
  ricostruzione di un backup tramite `Manifest.db` richiede una directory di
  backup estratta; ZIP64, archivi multi-disco ed espansione annidata non sono
  supportati, mentre i membri cifrati sono saltati con un avviso di copertura.

I backup cifrati vengono riconosciuti ma non decifrati dal progetto. Devono essere decifrati con un flusso affidabile e documentato prima della scansione. Non passare la password di un backup sulla riga di comando e non inserirla mai nel repository.

Ogni input è trattato come non affidabile. Lo scanner rifiuta contenitori ZIP
pericolosi, salta membri e collegamenti non sicuri e segnala i limiti di risorse
raggiunti. Gli archivi annidati non vengono espansi. Non scrive intenzionalmente
nella directory delle evidenze.

## Avvio rapido

Richiede Python 3.11 o successivo e non ha dipendenze runtime di terze parti.

```console
python -m pip install -e .
antiware-ios --help
antiware-ios validate-rules rules/example-rules.json
antiware-ios scan /percorso/evidenze --rules rules/example-rules.json --json ./reports/scansione.json --html ./reports/dashboard.html
```

`--rules` può essere ripetuto per combinare pack nativi locali e file STIX2 supportati. Input, regole e output restano locali. Il pack di esempio usa solo domini riservati `.test`: dimostra il funzionamento e non rileva campagne reali.

Una scansione IOC richiede almeno un file `--rules`. Usa `--posture-only`
soltanto quando vuoi intenzionalmente osservazioni di configurazione/postura
senza correlazione IOC: questa modalità è indicata separatamente e non viene
mai mostrata come un risultato IOC senza corrispondenze.

Contratto del comando:

- al termine viene mostrato in console un riepilogo leggibile;
- `--json PERCORSO` scrive un report versionato e leggibile da programmi;
- `--html PERCORSO` scrive un singolo file HTML senza asset remoti, script o chiamate di rete;
- `--include-paths` include volontariamente percorsi forensi che possono
  contenere dati personali; senza l'opzione, target ed evidenze usano
  riferimenti opachi;
- i report esistenti restano intatti salvo uso esplicito di `--force`, e gli output non possono essere scritti dentro la directory delle evidenze;
- il codice di uscita `0` indica scansione completata, anche in presenza di finding;
- il codice `2` indica input, regole o scansione richiesti non validi;
- il codice `1` è riservato a un errore interno inatteso.

I finding sono dati, non errori di processo. Una pipeline deve valutare i campi del report invece di trattare un finding come un crash.

## Flusso guidato

### 1. Preparare senza distruggere evidenze

Lavora su una copia. Conserva backup o esportazione originali senza modifiche, registra come sono stati acquisiti e proteggili su un volume cifrato con accesso ristretto. Non rinominare o cancellare file interni al backup. Reset, rimozione di profili, modifiche agli account e aggiornamenti possono alterare evidenze; se la sicurezza personale lo consente, concorda prima la preservazione con una persona qualificata.

### 2. Verificare la copertura

Esegui `validate-rules` prima dell’analisi. Al termine controlla tipo di input,
conteggi degli artefatti, elementi saltati, avvisi dei parser, ID dei pack
disponibili, hash del ruleset combinato e limiti applicati. Un dato mancante è
una limitazione, mai un esito implicito positivo.

### 3. Analizzare offline

Lo scanner crea osservazioni normalizzate da manifest e artefatti supportati e applica matching deterministico. Non esegue file, non carica estensioni SQLite, non interroga servizi di reputazione e non scarica aggiornamenti IOC. Con le stesse evidenze, versione dello strumento, limiti applicati e hash del ruleset combinato, il risultato è riproducibile.

### 4. Comprendere le evidenze

La dashboard locale è uno strumento di revisione, non una schermata di verdetto. Comprende:

- **Ambito e copertura:** stato dell'analisi, completezza della copertura, input rilevato, artefatti esaminati, limiti applicati, elementi saltati e avvisi non fatali;
- **Postura:** osservazioni rilevanti per la sicurezza che non dimostrano automaticamente la presenza di spyware;
- **Finding:** severità, confidenza, tipo di indicatore, valore normalizzato, riferimento all’evidenza, motivazione e provenienza disponibile della regola;
- **Passi successivi:** indicazioni deduplicate su preservazione, verifica, escalation e postura;
- **Limitazioni:** sorgenti non disponibili e conclusioni che la scansione non può sostenere.

Corpi dei messaggi, contatti, titoli della cronologia e percorsi utente assoluti sono omessi per impostazione predefinita. I riferimenti sono minimizzati o pseudonimizzati. Il report contiene comunque metadati sensibili e va protetto come le evidenze sorgenti.

### 5. Agire in modo proporzionato

Usa spiegazione e confidenza, non soltanto il colore:

1. **Osservazione informativa/di postura:** verifica il contesto. Un profilo gestito o un’app enterprise possono essere legittimi. Chiedi al proprietario o all’organizzazione prima di modificarli.
2. **Finding da verificare:** conserva report e artefatto, controlla la provenienza della regola e cerca riscontri indipendenti.
3. **Indicatore ad alta confidenza o notifica di minaccia Apple:** prendilo seriamente. Se opportuno usa un secondo dispositivo affidabile, verifica la notifica accedendo direttamente a `account.apple.com`, preserva le evidenze e chiedi assistenza qualificata. Non aprire link presenti in una presunta notifica.
4. **Riduzione dell’esposizione:** installa il software Apple corrente e valuta la Modalità di isolamento se la persona può essere un bersaglio individuale. Queste azioni modificano lo stato del dispositivo; preservazione e sicurezza immediata determinano l’ordine.

Lo strumento non elimina, mette in quarantena, resetta, aggiorna o modifica automaticamente un dispositivo iOS.

## Regole

Il JSON nativo v1 e le forme di compatibilità accettate per interoperabilità
sono limitati e validati. Il formato canonico da creare è mostrato dal pack di
esempio. I pack creati per il progetto dovrebbero dichiarare ID stabili, tipi,
valori, modalità di confronto, severità, confidenza, famiglia/tag e fonti
primarie; i default di compatibilità non sostituiscono la provenienza. Le
espressioni regolari fornite dai pack non sono supportate in v1.
[`rules/example-rules.json`](rules/example-rules.json) contiene soltanto un
esempio non operativo.

MVT usa file STIX2 per gli indicatori supportati. Antiware ignora gli oggetti del bundle che non sono indicatori e rifiuta espressioni indicatore non supportate o composte, senza considerarle silenziosamente valutate.

I domini e le componenti schema/host degli URL vengono normalizzati; percorso e
query mantengono maiuscole e minuscole. Di conseguenza le regole URL exact,
prefix e contains sono sensibili al maiuscolo dopo la normalizzazione di
schema/host.

La provenienza delle regole fa parte dell’evidenza. Un indicatore pubblico può
essere obsoleto, riassegnato, troppo ampio o trascritto male. I report
conservano l'hash del ruleset combinato, i metadati ID/versione disponibili, il
riferimento sorgente di ciascuna regola che produce un finding e un avviso
aggregato per le regole prive di provenienza pubblica validata. Un pack privo
di provenienza resta visibilmente incompleto e non va trattato come autorevole.

## Sviluppo e verifica

```console
python -m compileall -q src/antiware_ios tests
python -m unittest discover -s tests -v
python -m antiware_ios validate-rules rules/example-rules.json
```

Su Windows usa `powershell -ExecutionPolicy Bypass -File scripts/quality-loop.ps1`; su macOS o Linux usa `bash scripts/quality-loop.sh`. Il processo è descritto in [`docs/DEVELOPMENT_LOOP.md`](docs/DEVELOPMENT_LOOP.md); il prompt riutilizzabile per l’agente manutentore è in [`prompts/MAINTAINER_AGENT.md`](prompts/MAINTAINER_AGENT.md).

Il percorso misurabile dal triage puntuale a baseline, distribuzione affidabile delle regole, acquisizione guidata e threat hunting valutato è in [`docs/ROADMAP.md`](docs/ROADMAP.md).

Nel repository sono ammesse soltanto fixture sintetiche. Non aprire issue o pull request contenenti backup reali, output MVT, log, report, numeri telefonici, dati di Account Apple, identificativi di dispositivo o dati di un incidente. Leggi [`CONTRIBUTING.md`](CONTRIBUTING.md) e [`SECURITY.md`](SECURITY.md).

## Modello di sicurezza e limiti

Il confine completo è in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). Limiti essenziali:

- backup ed esportazioni sono viste incomplete del dispositivo;
- spyware sofisticati possono non lasciare artefatti disponibili, cancellarli o usare indicatori assenti dai pack;
- lo scanner non vede memoria live, kernel, firmware radio, Secure Enclave, traffico cifrato o intelligence interna Apple;
- i timestamp possono mancare, essere trasformati o manipolati;
- i controlli di postura dipendono dal contesto e possono produrre falsi positivi;
- un match IOC può essere un falso positivo; nessun match può essere un falso negativo.

Non descrivere mai la scansione come una “certificazione di pulizia” o sicurezza.

## Fonti primarie

- Apple Platform Security, [App security overview](https://support.apple.com/guide/security/app-security-overview-sec35dd877d0/web) — firma del codice, distribuzione, sandbox e controlli della piattaforma.
- Supporto Apple, [Informazioni sulle notifiche di minaccia Apple e sulla protezione dallo spyware mercenario](https://support.apple.com/it-it/102174) — verifica della notifica e indicazioni di escalation.
- Supporto Apple, [Informazioni sulla Modalità di isolamento](https://support.apple.com/it-it/105120) — scopo, compromessi e attivazione.
- Mobile Verification Toolkit, [documentazione](https://docs.mvt.re/en/stable/) e [Indicators of Compromise](https://docs.mvt.re/en/stable/iocs/) — analisi dei backup e sottoinsieme STIX2 supportato.

I link forniscono contesto autorevole, non approvazione del progetto. Antiware iOS Triage non è affiliato ad Apple o ai manutentori di MVT.

## Licenza

MIT. Vedi [`LICENSE`](LICENSE).
