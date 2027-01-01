## 0.5.38

- Progress záznam přešel na schéma 2 a trvale ukládá identitu check-only workeru: PID, Linux procfs starttime a kernel boot ID.
- Při dalším spuštění supervisor ověří, zda původní worker stále běží. Odpovídající živý proces ponechá beze změny; chybějící proces, PID reuse nebo změna boot ID uzavře CHECK_STARTED jako FAILED_LOCKED.
- Nečitelný nebo neplatný procfs/boot ID důkaz ponechá záznam uzamčený. Žádné automatické opakování kontroly ani změna nftables.
- Doplněny testy živého procesu, ukončeného procesu, PID reuse, předchozího bootu, nečitelného procfs a zachování terminálních záznamů.
- Firewall apply, mutující rollback a systemd služba zůstávají zakázány.

## 0.5.37

- Po bezpečném ukončení a reapnutí check-only potomka supervisor nyní pod transakčním zámkem uzavře osiřelý progress CHECK_STARTED jako FAILED_LOCKED.
- Recovery nikdy neopakuje kontrolu, nepřepisuje terminální záznam CHECK_ONLY_VERIFIED/FAILED_LOCKED a při chybě progress úložiště selže uzavřeně.
- Doplněny testy chybějícího záznamu, přechodu CHECK_STARTED, zachování terminálních stavů a callbacku až po ukončení potomka.
- Pokud spadne i nadřazený supervisor dříve, než cleanup provede, CHECK_STARTED zůstává uzamčený; restart procesu jej automaticky neopravuje. Samostatný administrátorský recovery workflow a jakákoli mutace firewallu zůstávají nedokončené.

## 0.5.36

- Dokončena první procesní izolace check-only rollback workeru: lib/firewall_rollback_supervisor.py spouští pevný worker entrypoint v procesu spawn; IPC požadavek nemůže dodat příkaz, cestu ani callback.
- Výchozí cesta handle_check_only_connection() nyní používá supervisor. Worker odpovídá pouze malou verzovanou obálkou (max. 1 KiB); diagnostika, snapshot ani restore batch se procesu volajícího nevrací.
- Supervisor vynucuje timeout workeru, omezuje velikost odpovědi a při timeoutu/poruše ukončí potomka; chybný výsledek končí fail-closed jako failed_locked. Úspěch se potvrzuje pouze po validaci úplného check-only reportu.
- Testy pokrývají timeout, nadlimitní a neplatnou odpověď, pád potomka, minimalizovanou úspěšnou/chybovou obálku a použití supervisoru z IPC.
- GitHub Actions run #1026: všechny kontroly včetně Python unit testů, release archivu a Debian Bookworm/nftables namespace testu úspěšné.
- Nejde o mutující rollback worker ani systemd službu. application_allowed=false, rollback_allowed=false; firewall se nemění. Nedokončené CHECK_STARTED se po pádu zatím samo neopravuje a vyžaduje samostatný recovery návrh.

## 0.5.35

- Dokončen další knihovní základ check-only IPC protokolu: striktní požadavek a odpověď, délkové rámování s limitem 4096 bajtů a streamové `receive_ipc_frame()` / `send_ipc_frame()` s obsluhou částečného čtení a zápisu, EOF a socketových chyb. Konečný timeout musí nastavit budoucí volající.
- Přidáno čtení kernelových Unix socket peer credentials přes Linux `SO_PEERCRED` a samostatná allow-check funkce pro explicitní očekávané UID a volitelné GID. Žádné výchozí UID není předpokládáno.
- Negativní testy pokrývají neplatná credentials, neshodu UID/GID, poškozené rámce a hranice délky.
- GitHub Actions run #970: Bash syntax, statické testy, Python unit testy, sestavení release archivu a Debian Bookworm/nftables izolovaný namespace test – vše úspěšné.
- Jde o knihovní validační milník, nikoli IPC server nebo samostatný worker. Unix socket server, systemd identita služby, crash recovery a skutečný firewall rollback zůstávají nedokončené a zakázané.

## Unreleased

- Roadmapa rozšířena o budoucí volitelné DNS filtrování domén a kategorií pro domácnosti a instituce: vlastní allow/deny seznamy, profily pro VLAN/klienty, časová pravidla, bezpečné zdroje seznamů a audit. Je výslovně uvedeno, že DNS filtrování samo neblokuje obcházení přes DoH/DoT, VPN ani přímé IP adresy. Funkce zatím není implementována.


- Přidána a otestována validační hranice pro již otevřený systemd AF_UNIX stream listener: kontrola socket type, LISTEN stavu a přesné cesty; bez otevírání deskriptorů nebo accept loopu.

- Doplněn návrhový kontrakt prvního root-only check-only IPC endpointu: UID/GID 0, adresář socketu 0700, socket 0600, systemd socket activation a explicitní hardening/akceptační brány. Záměrně nejde o neprivilegovanou service account; ta by vyžadovala redesign vlastnictví chráněných úložišť.
- Přidán `handle_check_only_connection()`: obslouží jedno přijaté AF_UNIX spojení, nastaví konečný timeout, ověří kernelové SO_PEERCRED UID/GID, přijme právě jeden bounded check-only požadavek a odešle minimální úspěšnou odpověď pouze po ověření výsledku workeru. Při chybě spojení ukončí bez diagnostického úniku.
- Testy pokrývají skutečný socketpair, autentizované spojení, odmítnutí nesprávného UID, chybný report tvrdící mutaci a neplatné timeouty. Handler není listener/server; bind/listen/accept, systemd unit a crash recovery stále chybí.

- Concurrentní compare-and-swap test potvrzuje, že ze dvou souběžných přechodů progress záznamu uspěje nejvýše jeden.
- Simulace přerušení procesu potvrzuje, že trvalý `CHECK_STARTED` nelze při opakovaném pokusu přepsat; automatické zotavení zatím není implementováno.

- Přidán `lib/firewall_rollback_progress.py`: root-only, checksumově ověřované a atomicky zapisované progress záznamy svázané s UUID transakce a pokusu; změny používají společný transakční zámek a compare-and-swap.
- Progress store zatím povoluje pouze `CHECK_STARTED`, `CHECK_ONLY_VERIFIED` a `FAILED_LOCKED`; neobsahuje žádnou fázi APPLY/ROLLBACK. Check-only worker jej nyní používá: při zahájení založí záznam, při úspěchu jej uzavře jako `CHECK_ONLY_VERIFIED` a při chybě jako `FAILED_LOCKED`. Doplněno 9 testů úložiště a testy integrace workeru.
- Přidán check-only worker boundary `lib/firewall_rollback_worker.py`: znovu validuje úplný výsledek preflightu a vrací pouze omezený report bez restore dávky.
- Worker boundary odmítá neúplné důkazy, nesoulad transakce, neočekávaný journal state i jakýkoli report tvrdící mutaci nebo povolení aplikace; journal ani firewall nemění.
- Doplněny unit testy bezpečného reportu a fail-closed odmítnutí chybných výsledků; dokumentace výslovně rozlišuje check-only boundary od skutečného izolovaného rollback workeru.
- **Skutečný mutující worker, procesní/service izolace, zotavení po pádu, idempotentní resume a post-restore ověření stále chybí; firewall apply zůstává zakázán.**
- Rozšířen read-only rollback preflight: po ověření journalu, snapshotu, identity transakce a živého fingerprintu vytváří plán pro přesné odstranění dříve neexistující vlastněné tabulky nebo pro atomickou obnovu předchozí vlastní tabulky.
- Preflight navíc znovu ověřuje důvod rollbacku proti aktuálnímu kernel boot ID a systémovému času; odmítne nevypršelý deadline nebo nepravdivý příznak změny bootu.
- U deadline rollbacku navíc vyžaduje, aby i čas zaznamenaného přechodu journalu `ROLLBACK_REQUIRED` nebyl před samotným deadlinem.
- Přidán samostatný test pro podvržený/předčasný přechod do `ROLLBACK_REQUIRED` i pro systémové hodiny, které se vrátí před zaznamenaný přechod.
- Přidán striktní read-only capture celého nftables JSON rulesetu pro opětovné ověření přes rollback planner; pevný příkaz `nft -j list ruleset`, bez shellu a bez mutace.
- Veřejné API watchdog journalu nově odmítá přechody z `ROLLBACK_REQUIRED` a `ROLLING_BACK`; tyto kroky zůstanou vyhrazené budoucímu rollback workeru pod společným transakčním zámkem.
- Vytvoření watchdog journalu je nyní omezeno výhradně na čistý stav `PREPARED` bez fingerprint evidence; rollbackové a aktivní stavy lze dosáhnout pouze validovanými stavovými přechody.
- Snapshot decoder nyní odmítá duplicitní JSON klíče a nefinite číselné hodnoty; doplněny negativní testy proti nejednoznačnému uloženému důkazu.
- Check-only hranice nftables nově přijímá i jediný přesný příkaz `delete table inet router_control_zones` pro scénář, kdy tabulka před transakcí neexistovala; jakýkoli další příkaz je odmítnut.
- Read-only planner pro předchozí stav `absent` nyní vrací přesnou inertní delete-only dávku, kterou lze předat stejné check-only hranici jako atomickou obnovu stavu `owned`.
- Rollback preflight nyní před úspěšným výsledkem spustí `nft -c -f -` nad přesnou dávkou a ověří návratový report; případná chyba nebo nejednoznačný výsledek preflight odmítne.
- Výsledek preflightu výslovně vrací `rollback_worker_ready=false`, aby se ověření podmínek nezaměňovalo za existujícího nebo připraveného workeru.
- Debian Bookworm/nftables 1.0.6 namespace integrační test nyní ověřuje i delete-only dávku přes `nft -c`, bez aplikace a bez zásahu do hostitelského firewallu.
- Integrační test po `nft -c` znovu načte ruleset a ověří, že vlastněná tabulka stále existuje; tím explicitně potvrzuje, že check-only nic neaplikoval.
- Doplněny testy obou předchozích stavů, scope atomické dávky, fail-closed capture, nezměněného journalu a odmítnutí veřejných rollback přechodů.
- **Rollback worker ani firewall apply stále nejsou implementované nebo povolené.** Plány jsou pouze inertní data; CI musí potvrdit aktuální změny a následovat budou izolované testy workeru.


## 0.5.34

- Přidán lokální SHA-256 manifest všech volitelných shellových modulů v `config/extra-modules.sha256`.
- Loader před každým načtením kontroluje úplnost seznamu, duplicity, formát, vlastníka, oprávnění a hash všech doplňků; při nesouladu modul odmítne.
- Přidány negativní testy změněného, chybějícího a nemanifestovaného modulu a nebezpečných oprávnění manifestu.
- Manifest je záměrně označen jako lokální kontrola integrity, nikoli kryptografický podpis nebo sandbox; podepsaný Ed25519 release manifest a izolované spouštění zůstávají dalšími kroky.

## 0.5.33

- Přidán plán bezpečnostního testování a penetračního auditu v `docs/SECURITY_TESTING.md`.
- Definován laboratorní režim pro plnohodnotné exploitační testy, Rules of Engagement, izolaci, pravidla pro agentní nástroje a povinný formát nálezů.
- Plný rozsah testování je povolen na obnovitelné izolované kopii s testovacími daty; produkční router a domácí síť nejsou cílem exploitačních testů.
- Doplněna předvydávací bezpečnostní akceptační brána před 1.0.

## 0.5.31

- Přidán bezpečnostní model důvěryhodnosti doplňků a ochrany dodavatelského řetězce (`docs/MODULE_TRUST_SECURITY.md`).
- Zdokumentováno kritické omezení současného loaderu: shellové doplňky se načítají přes `source` do root procesu; vypnutí modulu není sandbox.
- Roadmapa nyní požaduje kontrolu integrity a oprávnění, podepsané manifesty Ed25519, správu/revokaci klíčů, audit, SBOM a izolovaný neprivilegovaný běh přes omezený broker.
- Do dokončení izolace se nepodporují neprověřené doplňky třetích stran ani vzdálené/automatické instalace.
- Jde o návrh a dokumentační milník; runtime ochrana doplňků zatím není implementována.

## 0.5.30

- Přidán volitelný offline kalendář svátků a Easter Eggů do `modules/extra/`.
- Kalendář zahrnuje české státní svátky, vypočítá Velikonoce, připomíná Ručníkový den 25. května a nabízí vánoční období do 6. ledna.
- Easter Eggy se zobrazují pouze po ručním výběru, lze je vypnout a nemají síťové ani systémové vedlejší účinky.
- Přidány jednotkové testy kalendáře.

- Přidán centrální plán vývoje `docs/ROADMAP.md` s verzemi 0.5.x až 1.0.0 a etapou po 1.0.
- Do roadmapy doplněn bezpečný aktualizátor router-control oddělený od aktualizací Debianu, včetně podpisu manifestu, integrity, staged install a rollbacku.
- Přidán read-only canonicalizer snapshotu firewallu s úzkým allowlistem pro vlastněnou tabulku, regular chain a přesně vymezené match/verdict výrazy; odmítá hooky, cizí objekty i nepodporované výrazy.
- Canonicalizer zachovává pořadí pravidel, odstraňuje pouze runtime handles a vyžaduje established/related, invalid a závěrečný default drop. Neprovádí restore ani negeneruje příkaz nft.
- Zpřesněny cíle pro fail2ban, volitelný CrowdSec, správu doplňků ve webovém GUI a AI asistenta po 1.0.

## 0.5.27

- Veřejné API watchdog journalu již nepovoluje přechod PREPARED → ARMED pouhým předáním fingerprint slovníku.
- ARMED bude možné nastavit až budoucím transakčním koordinátorem po ověření čerstvého live fingerprintu a nezávislé připravenosti rollback workeru.
- Interní locked přechod zůstává dostupný pro koordinátor, který již drží transakční zámek; testy oddělují veřejné odmítnutí od interního CAS přechodu.
- Watchdog worker, jeho readiness ověření a firewall apply stále nejsou implementovány.
 
## 0.5.26

- Vytvoření watchdog journalu nyní stejně jako jeho stavové přechody vyžaduje společný transakční zámek.
- Interní koordinátor, který zámek již drží, používá oddělenou locked funkci; nevzniká reentrantní flock přes další file descriptor.
- Testy ověřují odmítnutí vytvoření journalu při obsazeném zámku a sdílení zámku mezi vytvořením a přechodem.
- Tím je serializována i create-only cesta; fingerprint provenance, firewall apply, watchdog arm a rollback worker zůstávají neimplementované.

## 0.5.25

- Watchdog journal state transitions nyní získávají společný transakční zámek před samostatným zámkem journalu.
- Zámek zůstává držen přes kontrolu očekávaného stavu, atomickou náhradu journalu a synchronizaci adresáře; při obsazení transakčního zámku se journal nezmění.
- Read-only watchdog checker získává stejný transakční zámek ještě před načtením journalu; při souběžné transakci vrací FAILED_LOCKED a nerozhoduje podle zastaralého stavu.
- Přidán interní vstup pro koordinátor, který již transakční zámek drží; veřejná funkce jej znovu nezískává přes druhý file descriptor.
- Doplněny testy blokace přechodu a odmítnutí vyhodnocení checkerem při obsazeném zámku.
- Firewall apply, post-apply evidence, watchdog arm a rollback worker zůstávají neimplementované; síť se nemění.

## 0.5.24

- Společný transakční zámek je nyní zapojen do přípravy firewallové transakce a read-only ověření připraveného stavu.
- Příprava drží zámek přes vytvoření a kontrolní načtení snapshotu i PREPARED journalu.
- Read-only ověření drží stejný zámek přes načtení journalu/snapshotu a čerstvý fingerprint nftables.
- Při obsazeném nebo nebezpečném zámku obě operace selžou uzavřeně; testy ověřují, že se při blokaci neprovede zápis ani nftables capture.
- Přechody journalu, watchdog checker, budoucí apply, post-apply evidence a rollback zatím nejsou všechny pod společným zámkem. Firewall apply zůstává zakázán.

## 0.5.23

- Přidán samostatný kernelový transakční zámek pro budoucí serializaci firewallových operací.
- Zámek používá flock, kontroluje vlastníka a práva adresáře i souboru, odmítá symlinky a hardlinky a ověřuje identitu inode.
- Podporuje neblokující získání a omezený timeout; zánik procesu uvolní kernelový zámek automaticky.
- Přidány multiprocess testy souběhu, timeoutu, uvolnění po ukončení procesu a odmítnutí nebezpečných cest.
- Zámek zatím není zapojen do koordinátoru celé transakce. Firewall apply, watchdog arm ani rollback zůstávají zakázány.

## 0.5.22

- Přidána read-only kontrola připravené transakce proti živému nftables rulesetu.
- Kontrola znovu načte PREPARED journal a snapshot ze zabezpečeného úložiště, ověří jejich vazby na transakci a boot ID a interně získá fingerprint vlastněné tabulky.
- Změna spravované tabulky, nesoulad identity nebo chyba capture znamená odmítnutí pokračování.
- Kontrola nic neukládá, nearmuje watchdog, nepovoluje aplikaci a není důkazem stavu po aplikaci.
- Doplněny testy shody, změněného rulesetu a chybných vazeb; aktualizován bezpečnostní kontrakt.

## 0.5.21

- Přidán read-only capture helper, který získává čerstvý nftables JSON pevným příkazem `nft -j list ruleset` bez shellu a bez mutačních operací.
- Capture odmítá timeout, chybu příkazu, prázdný či nadlimitní výstup, neplatný/nejednoznačný JSON a chybějící nebo cizí vlastnický marker.
- Fingerprint se počítá pouze z přesně vlastněné tabulky; capture zatím nic neukládá, nearmuje watchdog a nepovoluje firewall apply.
- Přidány testy úspěšného capture a fail-closed chyb, statické kontroly a zahrnutí testu do release archivu.

## 0.5.20

- Zvýšeno schéma watchdog journalu na 2, protože se změnil povinný formát; starší journaly se odmítnou a vyžadují ruční posouzení.
- Rozšířen watchdog journal o volitelnou fingerprint evidence; stav PREPARED ji zatím neobsahuje.
- Přechod PREPARED → ARMED vyžaduje validní fingerprint vlastněné tabulky a atomicky jej sváže s transaction ID, snapshot ID, boot ID a schématem journalu.
- Watchdog odmítá aktivní a rollbackové stavy bez evidence nebo s nesouladnou vazbou.
- Fingerprint lze připojit pouze při přechodu do ARMED; ostatní přechody jej nesmějí měnit.
- Doplněny testovací fixture pro novou strukturu journalu. Firewall apply ani rollback worker nejsou implementovány a zůstávají zakázány.

## 0.5.19

- Přidán read-only fingerprint kompletní vlastněné nftables tabulky `inet router_control_zones` s kanonickým JSON a SHA-256.
- Fingerprint odmítá chybějící či cizí vlastnický marker, nejednoznačné položky a nepodporované objekty cílové tabulky.
- Změna spravované tabulky změní fingerprint; změny nesouvisejících tabulek jej neovlivní.
- Přidány unit testy a zahrnutí modulu, testů a rollback kontraktu do release archivu.
- Fingerprint se zatím pouze počítá; není uložen v transakčním journalu a nepovoluje aplikaci ani rollback.

## 0.5.18

- Zpřísněna validace boot ID a transaction ID; do journalu se ukládají kanonická UUID.
- Ošetřeny nečíselné, nekonečné a nepřevoditelné časy i deadline, který kvůli přesnosti floatu neposune časové okno.
- Rozšířeny testy selhání zápisu journalu, kontrolního čtení snapshotu/journalu, kolize aktivní transakce a neplatných vstupů.
- Při selhání přípravy se nikdy nevrací povolení k aplikaci nftables; případný snapshot bez journalu zůstává zachován k ruční kontrole.

## 0.5.17

- Přidán fail-closed koordinátor přípravy firewallové transakce: vytvoření a kontrolní načtení omezeného snapshotu a journalu PREPARED.
- Při nesouladu, chybě úložiště nebo neznámém vlastnictví tabulky se příprava odmítne; případný osamocený snapshot se nemaže.
- Aplikace nftables a přechod do ARMED zůstávají výslovně zakázané, dokud nebude dokončen nezávislý rollback worker.
- Přidány unit a statické testy a zahrnutí modulu do release archivu.

## 0.5.16

- Přidán diagnostický CLI režim read-only watchdog checkeru s jednoznačnými exit kódy.
- Přidána omezená systemd oneshot service a periodický timer (15 s po bootu, poté každých 10 s).
- Service běží bez capabilities, bez síťového přístupu a s read-only systémem souborů; pouze čte watchdog journal a zapisuje diagnostiku do journalu systemd.
- Jednotky nejsou automaticky povolovány ani nasazovány; předpokládají připravený root-only journal adresář a instalaci v /opt/router-control.
- Přidány CLI testy, statické kontroly, dokumentace a release archive manifest.
- Žádné nftables operace, změny journalu ani rollback nejsou prováděny.

## 0.5.1

- Přidán samostatný validační model firewall zón (WAN/LAN/guest/VLAN) a pravidel mezi zónami.
- Zóny mají unikátní názvy a rozhraní, IPv4 síť a volitelný IPv6 prefix /64.
- Pravidla podporují explicitní povolení směru, protokol a volitelné TCP/UDP porty; výchozí politika je drop.
- Generátor vytváří oddělenou nftables tabulku, nepoužívá `flush ruleset` a nic neaplikuje.
- Přidány testy validace a vykreslování; automatické nasazení ani integrace do menu zatím nejsou součástí.

# Změny

## 0.5.32

- Přidána fail-closed kontrola volitelných shellových modulů před jejich načtením přes root-level Bash `source`.
- Kontrola odmítá symlinky, hardlinky, speciální soubory, nesprávného vlastníka, group/world-writable soubory a adresáře i cesty mimo `modules/extra/`.
- Přidány negativní testy a zahrnutí helperu i testů do release archivu.
- Jde o kontrolu integrity filesystemu, nikoli sandbox nebo důkaz neškodnosti kódu; neprověřené doplňky třetích stran zůstávají nepodporované.


## 0.5.28

- Přidán read-only plánovač rollbacku firewallu pro případ, kdy před transakcí cílová tabulka neexistovala.
- Plán vyžaduje shodu transakce, snapshotu, boot ID, vlastnického markeru a čerstvého post-apply fingerprintu.
- Plán neobsahuje nftables příkaz, nic neaplikuje a nepovoluje rollback; obnova dříve existující tabulky zůstává blokována do zavedení explicitního allowlistu výrazů a ověřené atomické dávky.
- Přidány testy změněného rulesetu, cizí tabulky, nesouladných vazeb a read-only chování.

## 0.5.0 – 2026-12-21

- Přidán validovaný datový model firewall politiky WAN/LAN.
- Přidán generátor nftables návrhu pro forward chain a IPv4 masquerading.
- Validace kontroluje názvy rozhraní, IPv4 síť, volitelný IPv6 prefix /64 a konzistenci pravidel.
- Politika se ukládá atomicky s právy 600; generátor nic neaplikuje a neprovádí flush ruleset.
- Přidány unit testy a zahrnutí do release archivu.
- Automatická aplikace, správa více zón a časově omezený rollback zatím nejsou implementovány.

## 0.4.10 – 2026-12-21

- Přidána správa volitelných modulů přímo do hlavního terminálového menu.
- Výběr aktivních doplňků bezpečně a atomicky aktualizuje pouze řádek DISABLED_MODULES; změna platí od dalšího spuštění menu.
- Přidána validace názvů proti skutečným souborům v modules/extra a odmítnutí symlinků či nejednoznačné konfigurace.
- Přidány unit testy správce konfigurace a dokumentace pro tvorbu vlastních modulů v docs/DEVELOPING_MODULES.md.
- Základní moduly zůstávají povinné a nelze je vypnout.

## 0.4.9 – 2026-12-21

- Přidán read-only nástroj pro syntaktickou kontrolu nftables pomocí `nft -c`; pravidla nenačítá.
- Kontrola odmítá chybějící, prázdný a symbolický konfigurační soubor a má časový limit.
- Firewall menu odděluje kontrolu od aplikace; načtení vyžaduje samostatné potvrzení a upozorňuje na riziko ztráty vzdáleného spojení.
- Přidány unit testy a zahrnutí nástroje do release archivu.
- Automatický rollback aktivního firewallu zatím není implementován.

## 0.4.8 – 2026-12-21

- Přidán read-only hardware smoke test pro ověření systemd služby a tří broker akcí jedním příkazem.
- Skript nic neinstaluje, nerestartuje služby ani nemění síťovou konfiguraci.
- Smoke test je součástí release archivu a prochází kontrolou Bash syntaxe.


## 0.4.7 – 2026-12-21

- Přidán read-only předletový test hardwaru a systému pro rychlou kontrolu před nasazením.
- Kontrola ověřuje systém, Python, systemd, `/proc`, `/sys`, síťová rozhraní, broker skupinu, socket a potřebné příkazy.
- Výstup rozlišuje blokující chyby, upozornění a informativní nálezy; nic nemění.
- Přidány testy a zahrnutí nástroje do release archivu.


## 0.4.6 – 2026-12-21

- Broker rozšířen o bezpečné read-only akce `status` a `diagnostics`.
- Opraven převod IPv4 adres z linuxové `/proc/net/route` tabulky (little-endian pole).
- Nové sběrače čtou pouze `/proc`, `/sys` a kapacitu filesystému; nespouštějí shell ani externí příkazy.
- Klient povoluje pouze tři explicitní read-only akce.
- Přidány izolované testy sběračů a broker dispatch.


## 0.4.5 – 2026-12-21

- Přidán omezený Python klient brokeru s kontrolou vlastníka, skupiny, typu a práv socketu.
- Přidána systemd jednotka brokeru s omezením schopností a síťových rodin adres.
- Přidány testy klientského protokolu a statické kontroly jednotky.
- README a release archive manifest aktualizovány.


## 0.4.4 – 2026-12-21

- Unix socket brokeru nyní používá vlastníka `root:router-control-broker` a režim `0660` místo `0666`.
- Správa rolí synchronizuje členství v transportní skupině; odebrání role odebere i přístup k socketu.
- Broker odmítne start, pokud transportní skupina neexistuje.
- Dokumentace a statické kontroly aktualizovány.


## 0.4.3

- Přidán první skutečný Unix-socket transport privilegovaného brokeru s identitou klienta ověřovanou přes kernelové SO_PEERCRED.
- První provozní fáze zpřístupňuje pouze read-only metriky; mutační i zatím neimplementované akce jsou odmítnuty.
- Přidána omezená JSON komunikace, kontrola velikosti a tvaru požadavku, fail-closed autorizace a bezpečné zacházení se socket cestou.
- Broker zatím není napojen do router-menu ani systemd a není určen k instalaci na router; přidány transportní testy a CI kontrola.

## 0.4.1

- Přidána root-only správa rolí existujících systémových účtů přes skupiny router-control-admin/operator/monitor.
- Správa zachovává ostatní skupiny uživatele, vyžaduje explicitní potvrzení, odmítá změny účtu root a při chybě se pokouší o obnovu původních spravovaných skupin.
- Přidána whiptail nabídka pro výpis účtů, přiřazení a odebrání role; změna se projeví po novém přihlášení.
- Hlavní menu zůstává root-only; neprivilegované operace čekají na samostatný úzce vymezený privilegovaný broker.

## 0.4.0

- Přidán read-only základ řízení přístupu podle systémových skupin: admin, operator a monitor; neznámé role jsou implicitně odmítnuty.
- Přidán Prometheus textfile exporter pro uptime, RAM, kořenový filesystém a síťové čítače; bez listeneru a bez síťových změn.
- Rozšířeny unit a statické testy a zahrnutí nových modulů do release archivu.
- Správa účtů, notifikace, Docker, úplná obnova systému a VPN správa zůstávají dalšími etapami.

## 0.3.21

- Zpřísněna read-only kontrola připravenosti LAN bridge: ověřuje také fyzickou identitu WAN portu.
- LAN port s přiřazenou IP adresou, administrativním stavem UP nebo aktivní routou je nyní blokující stav, nikoli pouze upozornění.
- Kontrola odmítá porty, které jsou již součástí jiné master vazby, a zachovává fail-closed chování při chybějících či neplatných datech.
- Přidány testy WAN/LAN MAC, adres, stavu UP, rout a absence síťových mutací.
- Skutečné vytvoření bridge a přesun IP záměrně zůstávají vypnuté do dokončení transakční rollback pojistky.


## 0.3.20

- Přidána pouze čtecí předběžná kontrola připravenosti budoucího LAN bridge.
- Kontroluje fyzickou identitu vybraných LAN portů, MAC adresy, existující master vazby, typ rozhraní a rezervované jméno rc-lan0.
- Existující IP adresy a aktivní porty jsou výslovně hlášeny jako varování; cizí bridge ani nadřazené vazby se nepřebírají.
- Kontrola nevytváří bridge, nemění linky, adresy, routování ani služby; přidány testy a CI zahrnutí.


## 0.3.19

- PPPoE stav kontroluje pouze záznamy vzniklé po spuštění spravovaného procesu, rozpozná jeho PPP rozhraní a ověří příznak UP v sysfs.
- Stav rozlišuje běžící proces, vytvořené rozhraní, rozhraní UP a dokončené vyjednání IP/IPv6 adresy; při nejednoznačném logu zůstává konzervativní.
- Přidány testy aktivního, vypnutého a nejednoznačného PPP rozhraní.


## 0.3.18

- Stav PPPoE nyní výslovně rozlišuje běžící a ověřený proces `pppd` od skutečně navázané PPP linky; status již nevydává samotný běh procesu za potvrzení linky.


## 0.3.17

- AUTHORS.md nyní výslovně popisuje role Jana Hoška, ChatGPT (OpenAI) a Gemini (Google), včetně rozlišení praktické AI asistence a právního autorství.
- Přidána explicitní obnova zastaralé PPPoE evidence: cleanup je možný pouze pokud PID v procfs vůbec neexistuje.
- PID reuse, cizí nebo neověřitelný proces cleanup blokuje; žádný proces se při cleanup neukončuje.
- Cleanup vyžaduje výslovné potvrzení a má samostatné testy.


## 0.3.16

- Zabezpečeno otevření PPPoE logu: odmítnutí symlinků a speciálních souborů, kontrola vlastníka root při produkčním běhu a vynucení práv 600.
- Přidány testy existujícího příliš otevřeného logu, symlinku a FIFO; ověřují, že cíl symlinku není změněn a proces se při nebezpečném logu nespustí.


## 0.3.15

- Projekt dostal licenci GNU GPL v3 nebo pozdější (`GPL-3.0-or-later`) v úplném znění.
- Přidán přehled projektových rolí a autorů; zadavatel je uveden jako iniciátor, autor koncepce a požadavků a akceptační tester.
- Přidán přehled externích systémových nástrojů a vysvětlení licenčního oddělení samostatně volaných programů.
- Licence a autoři jsou dostupní přímo z hlavního terminálového menu.
- Release kontroluje přítomnost licenčních a autorizačních dokumentů.


## 0.3.11

- Průvodce IP plánem před formulářem vysvětluje jednotlivá pole, očekávané hodnoty a příklady.
- Doplněno vysvětlení rozdílu mezi fyzickým WAN připojením (VDSL bridge/ONT/Ethernet) a protokolem WAN.
- Zpřesněny popisky položek formuláře IPv4/IPv6 a DHCP rozsahu.
- PPPoE formulář jasněji popisuje původ přihlašovacích údajů a ovládání zobrazení/skrytí hesla klávesou F2.

## 0.3.10

- Zpevněno ukládání PPPoE údajů: PAP, CHAP a soubor s heslem se při chybě zápisu vracejí do původního stavu.
- Přidán test simulovaného selhání zápisu CHAP souboru a ověření úplného rollbacku.
- Omezen maximální rozsah hesla s rezervou pro escapování formátu pppd.
- Průvodce před zadáním údajů ověřuje existenci adresáře /etc/ppp a upozorní na chybějící balíček ppp.

## 0.3.9

- Přidán generátor Debian pppd peer profilu z platného WAN/LAN plánu a uložených PPPoE údajů.
- Profil používá rp-pppoe.so, vybraný fyzický WAN nebo stabilní jméno budoucí VLAN, MTU/MRU 1492 a IPv6CP podle plánu.
- Profil se ukládá atomicky s právy 600; cizí existující soubor se nepřepisuje.
- Nová položka menu profil pouze připraví. pppd/pon se nespouští a VLAN ani síť se nemění.
- Přidány testy renderování profilu, VLAN názvu, IPv6 volby, oprávnění a odmítnutí cizího souboru.

## 0.3.8

- Přidán bezpečný modul pro interaktivní zadání PPPoE uživatelského jména a hesla.
- Heslo je ve formuláři standardně skryté; F2 dočasně přepíná zobrazení a skrytí. Heslo se zadává dvakrát.
- Tajemství se ukládá do samostatného root-only souboru; PAP/CHAP soubory obsahují jen uživatelské jméno a nepřímý odkaz na tajemství.
- Existující položky v pap-secrets a chap-secrets mimo spravovaný blok zůstávají zachovány.
- Přidána automatická testovací sada bezpečného ukládání a kontrola zahrnutí do release archivu.
- Zatím se nevytváří PPP peer konfigurace, nespouští pppd ani nemění síť.

## 0.3.7

- Textový průvodce WAN/IP návrhu nyní nabízí režim PPPoE a volitelné VLAN ID 1–4094.
- Předávání VLAN ID do validačního CLI je podmíněné neprázdnou hodnotou; prázdné pole zůstává null.
- Rozšířen CLI test tak, aby ověřil vytvoření a načtení PPPoE návrhu s VLAN a nepřítomnost přihlašovacích údajů.
- PPPoE je stále pouze datový návrh. Přihlašovací údaje, VLAN rozhraní ani připojení se nevytvářejí a síť se nemění.

## 0.3.6

- Datový model WAN rozšířen o režim PPPoE a volitelné VLAN ID (1–4094).
- PPPoE přihlašovací údaje nejsou součástí IP plánu; bezpečné zadávání a ukládání bude samostatná etapa.
- Přidány testy PPPoE, VLAN a odmítnutí nepodporované statické IPv6 konfigurace PPPoE.
- Průvodce bude při zadávání hesla nabízet přepnutí zobrazení/skrytí; zatím není implementováno GUI ani připojení.

## 0.3.5

- Přidán společný datový model síťového návrhu pro IPv4 a IPv6.
- Přidán průvodce pro výběr WAN/LAN portů a návrh WAN IPv4/IPv6 režimů, LAN IPv4, DHCPv4 a LAN IPv6 prefixu.
- Validace kontroluje adresní rodiny, statické brány, překryvy podsítí, DHCP rozsah, prefix /64 a duplicity rozhraní.
- Návrhy se ukládají atomicky jako JSON s omezenými přístupovými právy a lze je samostatně ověřit.
- Návrh je pouze datový; nevytváří bridge a nemění aktivní síť, DHCP/DNS, Router Advertisements ani firewall.
- Přidány unit testy konfiguračního modelu a rozšířeny statické kontroly i release balení.

## 0.3.4

- Přidána read-only kontrola konfigurace dnsmasq pomocí `dnsmasq --test`; služba se nerestartuje.
- Zpřesněno zobrazení DHCP pronájmů a duplicit IP/MAC.
- Neúspěšné sousedské záznamy jsou označeny společně jako ARP/NDP, protože `ip neigh` může obsahovat IPv4 i IPv6.
- Přidán validační základ IPv4/IPv6: adresy s prefixy, CIDR sítě, překryvy podsítí a kontrola bran.
- Přidány automatické Python unit testy a jejich spuštění v CI i při sestavení archivu.
- Validační funkce zatím nemění síť a nejsou napojené na konfigurační průvodce.

## 0.3.3

- Přidán přehled právě načteného nftables rulesetu včetně handle identifikátorů.
- Zobrazení počítadel paketů, pokud jsou součástí konkrétních pravidel; funkce je pouze pro čtení.

## 0.3.2

- Přidán bezpečný průvodce pro návrh rolí WAN/LAN podle fyzických síťových karet.
- Návrh ukládá názvy rozhraní a MAC adresy do `/var/lib/router-control/network-plan.conf`.
- Přidána kontrola uloženého návrhu WAN/LAN bez spouštění jeho obsahu.
- Kontrola porovnává existenci rozhraní a uložené MAC adresy.
- Průvodce zatím nemění aktivní síťovou konfiguraci; slouží jako příprava pro další etapu.

## 0.3.1

- Oddělení povinných základních modulů v `modules/` od volitelných doplňků v `modules/extra/`.
- Základní moduly se načítají pevně; `DISABLED_MODULES` ovlivňuje pouze doplňky.
- Oprava načítání čtyř doplňků: interfaces, ssh, backup_verify a sysctl.
- SHA-256 soubory pro nově vytvořené zálohy i předobnovovací archivy.
- Ověření SHA-256 před obnovou; starší archivy bez kontrolního součtu vyžadují výslovné potvrzení.
- Přísnější kontrola archivů před obnovou: odmítnutí cest mimo `etc/`, odkazů a speciálních souborů.
- Linuxový balicí skript s kontrolou syntaxe, statickými testy, ověřením archivu a SHA-256.
- Základní dokumentace, statické testy a GitHub Actions CI.

