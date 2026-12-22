# Model nezávislého watchdogu firewallové transakce

**Stav: částečná implementace. Read-only checker i jeho systemd service/timer jsou připraveny; rollback worker není implementován.**

Tento dokument stanovuje bezpečnostní požadavky pro budoucí watchdog.
Nesmí být považován za povolení k aplikaci firewallových pravidel.

## 1. Oddělení od hlavního procesu

Watchdog nesmí být thread, asyncio task, timer ani child process, jehož
životní cyklus je svázán s CLI nebo webovým procesem router-control.

Cílová architektura používá samostatné systémové jednotky systemd:
- jednorázovou kontrolní službu, která načte a ověří transakční journal;
- timer, který kontrolní službu pravidelně spouští;
- samostatný rollback worker, který bude přidán až po dokončení a testech
  omezeného restore enginu.

Hlavní aplikace smí watchdog pouze požádat o přípravu/aktivaci přes
privilegovaný broker. Nesmí sama spouštět libovolný systemd příkaz ani
předávat do jednotek shell fragmenty, názvy příkazů nebo cesty od uživatele.

## 2. Trvalý transakční journal

Journal je jediným zdrojem pravdy pro rozhodnutí watchdogu. Musí být uložen
v předem vytvořeném root-owned adresáři s právy 0700. Každý journal má
práva 0600, pevné schéma, limit velikosti, ID transakce a vazbu na konkrétní
snapshot.

Zápis musí být atomický a nesmí následovat symlink. Před každou změnou
stavu se znovu ověří vlastník, typ, oprávnění, schéma a ID transakce.
Kontrolní součet odhaluje poškození, ale není autentizací proti rootovi.

Minimální pole:
- schema – verze journalu;
- transaction_id – náhodné ID transakce;
- state – jeden z povolených stavů;
- snapshot_id – přesná vazba na ověřený snapshot;
- boot_id – hodnota z /proc/sys/kernel/random/boot_id při aktivaci;
- created_at – UTC čas vytvoření;
- deadline_at – UTC nejzazší čas potvrzení;
- last_transition_at – UTC čas poslední změny;
- reason – omezený strojový kód, nikdy volný shell text.

Journal nesmí obsahovat PPPoE hesla, privátní klíče, tokeny ani jiné
nesouvisející tajné údaje.

## 3. Stavový automat watchdogu

Povolené stavy:
1. PREPARED – snapshot a journal existují a prošly kontrolou.
2. ARMED – watchdog byl aktivován a jeho samostatné spuštění ověřeno.
3. COMMITTED – nová nezávislá management relace potvrdila transakci.
4. ROLLBACK_REQUIRED – vypršel deadline, změnil se boot ID nebo nelze
   bezpečně potvrdit transakci.
5. ROLLING_BACK – rollback worker převzal transakci s exkluzivním zámkem.
6. ROLLED_BACK – přesný původní stav byl obnoven a následně ověřen.
7. FAILED_LOCKED – stav nebo vlastnictví nelze bezpečně určit; další
   automatické změny jsou zakázány.

Nepovolené, chybějící nebo poškozené hodnoty znamenají FAILED_LOCKED.
Stav se nikdy nesmí odhadovat podle existence procesu nebo běžící SSH relace.

## 4. Čas a restart systému

Watchdog musí evidovat boot ID. Pokud se boot ID liší od hodnoty uložené
při aktivaci, transakce se považuje za nepotvrzenou a přejde do
ROLLBACK_REQUIRED. Samotný wall-clock čas nestačí, protože může být
změněn NTP, RTC nebo správcem.

V rámci stejného bootu se deadline ověřuje proti UTC času a musí se
zohlednit skok systémových hodin. Implementace musí kombinovat absolutní
deadline s monotónním měřením běhu, nebo bezpečně přejít do
ROLLBACK_REQUIRED, pokud nelze čas vyhodnotit.

Po startu systému musí být journal zkontrolován dříve, než se povolí další
firewallová transakce. Poškozený nebo nejednoznačný journal nesmí být
automaticky smazán ani ignorován.

## 5. Závodní podmínky a idempotence

Všechny změny journalu a přechody stavů musí být chráněny exkluzivním
zámkem. Zámek musí být kernelový a jeho soubor root-owned v zabezpečeném
adresáři. Watchdog a rollback worker musí bezpečně zvládat opakované
spuštění.

COMMITTED lze nastavit pouze po ověření jednorázového potvrzení navázaného
na stejné transaction_id. Potvrzení nesmí být přijato pro jinou, starší
ani již ukončenou transakci. Opakované potvrzení stejné dokončené transakce
nesmí měnit stav.

Pokud watchdog a potvrzovací požadavek nastanou současně, rozhoduje atomicky
uložený stav pod zámkem. Po přechodu do ROLLBACK_REQUIRED už nelze
transakci potvrdit.

## 6. Systemd hardening

Jednotky budou root-owned, bez uživatelsky zapisovatelných drop-in souborů
a bez dynamického skládání ExecStart. Příkazy a cesty budou pevně dané.
Jednotky musí používat omezené capabilities, NoNewPrivileges,
ProtectSystem, ProtectHome, PrivateTmp a omezení adresových rodin
podle skutečné potřeby.

Watchdog kontrolní služba má mít pouze read-only přístup k journalu a
snapshotu. Přístup k nftables pro obnovu smí mít až samostatný rollback
worker po implementaci přesného allowlistu operací.

Timer nesmí být považován za důkaz úspěšného watchdogu jen proto, že je
aktivován. Před povolením firewallové aplikace musí být ověřeno, že jednotka
existuje, má očekávaný obsah a oprávnění, lze ji spustit a její kontrolní
služba úspěšně přečetla konkrétní transakci.

## 7. Pořadí implementace a testování

1. Validátor journalu a stavového automatu bez systémových změn.
2. Atomické root-only úložiště journalu.
3. Read-only watchdog checker, který pouze hlásí požadovaný přechod.
4. Systemd service/timer jednotky, nejprve v testovacím prostředí.
5. Testy restartu, změny boot ID, posunu času, souběhu a poškození journalu.
6. Teprve poté integrace s rollback workerem.
7. Až po ověření všech předchozích částí lze watchdog považovat za
   připravený k aktivaci při firewallové transakci.

Dokud není rollback worker dokončen, watchdog nesmí tvrdit, že dokáže
obnovit firewall. Read-only checker může pouze bezpečně identifikovat
transakci vyžadující rollback a vyhlásit ROLLBACK_REQUIRED nebo
FAILED_LOCKED.

## 8. První read-only implementační krok (0.5.12)

Modul `lib/firewall_watchdog.py` obsahuje čistě funkční validaci struktury journalu a vyhodnocení stavu. Nečte ani nezapisuje soubory, nespouští systemd, nečte nftables a neprovádí rollback. Umí pouze vrátit `WAIT_FOR_CONFIRMATION`, `WAIT_FOR_ARM`, `ROLLBACK_REQUIRED` nebo bezpečné terminální rozhodnutí. Výsledek výslovně uvádí `journal_changed=False`, `nftables_mutated=False` a `rollback_executed=False`.

Tento krok ověřuje pouze logiku stavového rozhodování v unit testech. Neprokazuje funkčnost watchdogu na běžícím systému.

## 9. Root-only úložiště journalu (0.5.13)

Modul `lib/firewall_watchdog_store.py` přidává bezpečné vytvoření a čtení watchdog journalu. Používá adresář vlastněný očekávaným UID s právy `0700`, soubor s právy `0600`, kontrolu vlastníka a typu souboru, `O_NOFOLLOW`, limit velikosti, kanonický JSON a SHA-256 kontrolní součet. Duplicitní JSON klíče, neplatné schéma, poškozený obsah a nebezpečné cesty jsou odmítnuty.

Vytvoření journalu je create-only: dočasný soubor je vytvořen exkluzivně, synchronizován a atomicky publikován hard-linkem. Existující journal se při vytvoření nikdy nepřepisuje.

Funkce `update_watchdog_journal` (0.5.14) používá samostatný root-only lock soubor a kernelový `flock(LOCK_EX | LOCK_NB)`. Přechod je compare-and-swap: volající musí předat očekávané transaction ID a původní stav. Povolené hrany stavového automatu a důvody jsou pevně vyjmenované. Zámek, journal i dočasný soubor se ověřují přes file descriptor; aktualizace se zapisuje do nového souboru, synchronizuje a publikuje atomickým `os.replace`, následovaným `fsync` adresáře. Změna identity transakce, zastaralý stav, neplatná hrana, obsazený zámek nebo čas jdoucí zpět znamenají odmítnutí.

Tento krok neznamená, že je povoleno potvrdit skutečnou síťovou transakci: je to pouze bezpečná persistence stavového automatu. Samotný kontrolní součet není autentizace proti rootovi.

Úložiště nečte ani nemění nftables, nespouští systemd a neprovádí rollback.

## 10. Zakázané chování

- žádné flush ruleset;
- žádné mazání nebo přepis cizích nftables objektů;
- žádný shell příkaz sestavený z dat journalu nebo uživatelského vstupu;
- žádné automatické mazání poškozeného journalu;
- žádné potvrzení podle původní SSH relace;
- žádná automatická aplikace pravidel po rebootu;
- žádné předstírání úspěšného rollbacku bez následného ověření.

Tato specifikace sama nespouští služby, nemění systemd ani nftables a
neinstaluje nic na cílový router.


## 10. Read-only checker (0.5.15)

Modul `lib/firewall_watchdog_check.py` načte journal přes zabezpečené
read-only úložiště a předá jej čisté funkci `evaluate_watchdog_journal`.
Aktuální boot ID čte z `/proc/sys/kernel/random/boot_id`; systémový čas
získává přes `time.time()`. Obě hodnoty lze při testování explicitně
předat, aby rozhodování bylo deterministické.

Při chybě čtení journalu, neplatném boot ID nebo neplatném/nedostupném
systémovém čase vrací checker `FAILED_LOCKED` a
`STOP_AND_REQUIRE_ADMIN`. Při vypršení deadline nebo změně boot ID
pouze oznámí `ROLLBACK_REQUIRED`. Neprovádí přechod journalu, nezapisuje
soubory, nespouští systemd, nevolá externí příkazy, nečte ani nemění
nftables a neprovádí rollback.

Unit testy pokrývají platný journal, vypršený deadline, změnu boot ID,
chybějící/poškozený journal, neplatný či nedostupný boot ID, nedostupný
systémový čas a nezměněný obsah journalu po kontrole.

Tato implementace je knihovní kontrolní krok, nikoli samostatná systemd
služba nebo timer. Neprokazuje funkčnost watchdogu po pádu procesu či
restartu systému a sama o sobě nepovoluje aplikaci firewallových pravidel.


## 11. Systemd read-only kontrola (0.5.16)

Přidány jednotky `router-control-firewall-watchdog.service` a
`router-control-firewall-watchdog.timer`. Service je jednorázová a spouští
pouze diagnostické CLI modulu `lib.firewall_watchdog_check`. Timer první
kontrolu naplánuje 15 sekund po startu a další kontroly po 10 sekundách.

Service používá pevnou cestu k instalaci a journalu, běží jako root bez
capabilities, s `NoNewPrivileges`, read-only systémem souborů,
izolovaným dočasným adresářem a bez síťových rodin socketů. Nemá přístup
k nftables ani možnost spouštět externí příkazy. Výstup JSON zapisuje do
systemd journalu. Exit kódy rozlišují běžný stav (0), nutnost rollbacku
nebo kontrolu rollbacku (2) a bezpečné zastavení pro administrátora (3).

Jednotky jsou součástí release archivu, ale nejsou automaticky povolovány
ani spouštěny instalací. Provozní nasazení vyžaduje předem připravený
root-owned adresář `/var/lib/router-control/firewall-watchdog` s právy
0700 a existující instalaci v `/opt/router-control`. Pokud podmínky
nejsou splněny, systemd službu přeskočí nebo skončí bezpečnou chybou.

Timer pouze opakovaně spouští read-only kontrolu. Neaktivuje firewall
transakci, nemění journal, nepotvrzuje transakci, neprovádí rollback
a nedokazuje dostupnost management spojení. Před nasazením na FUTRO je
nutná kontrola skutečného chování systemd a oprávnění v testovacím prostředí.


## 12. Příprava firewallové transakce (0.5.17)

Modul `lib/firewall_transaction.py` propojuje existující omezený snapshot
`inet router_control_zones` s watchdog journalem. Příprava nejprve vytvoří
snapshot pod ID transakce, bezpečně jej uloží a znovu načte. Teprve poté
vytvoří create-only journal ve stavu `PREPARED`; následně znovu načte oba
záznamy a ověří shodu ID transakce a snapshotu. Snapshot i journal používají
samostatné root-owned adresáře s právy 0700 a soubory 0600.

Při chybě zápisu journalu může zůstat osamocený snapshot. Ten se automaticky
nemaže: jde o bezpečnější variantu než riskovat odstranění důkazu nebo
přepsání existujících dat. Existující `active.json`, neznámé vlastnictví
tabulek, neplatný boot ID, čas nebo nesoulad kontrolního čtení přípravu
zastaví. V žádném chybovém případě tato fáze nepovoluje aplikaci pravidel.

Výstup vždy uvádí `application_allowed=false`, `watchdog_armed=false` a
`nftables_mutated=false`. Přechod do `ARMED` záměrně není implementován:
současná systemd jednotka je pouze read-only checker, nikoli rollback worker.
Dokud nebude nezávislý rollback worker skutečně připraven a jeho dostupnost
ověřitelná, nesmí být firewallová transakce aplikována.

Tato fáze nevolá `nft`, neprovádí preflight/apply, nespouští systemd a
neprovádí rollback. Nejde o potvrzení bezpečnosti runtime prostředí ani
o povolení použití na FUTRO.


## 13. Zpevnění validace přípravy transakce (0.5.18)

Příprava nyní vyžaduje UUID pro boot ID a explicitní ID transakce; hodnoty se
normalizují do kanonického malými písmeny zapsaného formátu ještě před uložením.
Neplatný typ, prázdné ID ani nekanonický obsah se nepřijme. Systémový čas se
bezpečně převádí na konečné číslo; odmítá se `NaN`, nekonečno, záporná hodnota,
přetečení převodu a deadline, který se kvůli omezené přesnosti čísla fakticky
neposune. UID úložiště musí být nezáporné celé číslo.

Testy navíc simulují chybu při zápisu journalu a nesoulad kontrolního čtení
snapshotu či journalu. V těchto případech příprava neskončí úspěchem a nikdy
nevrátí `application_allowed=true`. Snapshot vytvořený před selháním journalu
zůstává zachován; automatické mazání nebo opakování transakce není povoleno.

Stále jde pouze o přípravu ve stavu `PREPARED`. Tato změna nepřidává `ARMED`,
rollback worker, nftables apply ani provozní aktivaci systemd.
