# Roadmap projektu router-control

Tento dokument je hlavní orientační plán vývoje. Verze označují cílové etapy,
nikoli slib konkrétního data vydání. Funkce uvedené u budoucích verzí nejsou
implementované, dokud nejsou výslovně označené jako hotové a ověřené.

## Aktuální stav

- Aktuální vývojová verze: **0.5.38**
- Aktivní větev: `refactor/two-layer-architecture`.
- Vývoj pokračuje v bezpečném dokončení transakčního modelu firewallu a v ochraně důvěryhodnosti doplňků.
- Ve verzi 0.5.30 je přidán volitelný offline kalendář Easter Eggů; jde o čistě kosmetický doplněk bez vlivu na síťové funkce.
- Verze 0.5.31 přidala bezpečnostní model důvěryhodnosti a izolace doplňků.
- Verze 0.5.32 přidala fail-closed filesystem kontrolu doplňků. Verze 0.5.34 přidává lokální SHA-256 manifest ověřovaný před načtením; není podepsaný a není sandboxem. Shellové doplňky se stále vykonávají s právy root a třetí strany zůstávají nepodporované.
- Read-only rollback preflight nyní bezpečně načte journal a snapshot,
  ověří jejich transakční vazby, získá čerstvý nftables JSON ruleset a přes
  planner připraví inertní plán pro oba podporované předchozí stavy.
  Veřejné vytvoření journalu přijímá pouze čistý `PREPARED`; aktivní a
  rollbackové stavy vyžadují validovaný přechod. API journalu odmítá
  předčasné rollbackové přechody.
  Preflight znovu kontroluje i aktuální kernel boot ID a systémový čas proti důvodu rollbacku.
  U deadline triggeru kontroluje také čas přechodu journalu, který nesmí předcházet deadlinu.
  Negativní testy pokrývají předčasný zápis rollback stavu i návrat systémových hodin.
  Check-only nftables hranice ověřuje také přesnou delete-only dávku pro předchozí stav `absent`; stále ji pouze kontroluje, nikdy neaplikuje.
  Planner pro stav `absent` vrací přesně tuto inertní dávku, nikoli pouze obecný popis operace.
  Preflight před úspěchem ověří dávku přes `nft -c -f -` a fail-closed odmítne chybu či nejednoznačný výsledek.
  Výsledek výslovně označuje `rollback_worker_ready=false`: existuje pouze izolovaný check-only worker a supervisor. Mutující rollback worker neexistuje.
  Izolovaný Debian Bookworm/nftables 1.0.6 namespace test ověřuje tuto dávku skutečným `nft -c`.
  Následné read-back ověřuje, že check-only tabulku nezměnil.
- Snapshot decoder odmítá duplicitní JSON klíče a nefinite hodnoty, aby uložený důkaz nemohl mít více interpretací.
- Byl doplněn samostatný [IPC service contract](FIREWALL_ROLLBACK_IPC_SERVICE_CONTRACT.md): první check-only endpoint je záměrně root-only (UID/GID 0), socket je pevně určen na `/run/router-control/rollback.sock` s adresářem 0700 a socketem 0600. Nyní je implementován systemd entry point `lib/firewall_rollback_ipc_service.py`, který přijímá pouze jediný pojmenovaný aktivovaný FD, kontroluje cestu/socket, obsluhuje existující check-only listener a korektně ukončuje proces. Přidány jsou také vypnuté systemd `.socket` a `.service` jednotky. Produkční snapshot adresář je sjednocen na `/var/lib/router-control/firewall-snapshots`, watchdog/progress/lock na `/var/lib/router-control/firewall-watchdog`. Jednotky nejsou instalací povolovány ani spouštěny; sandbox a schopnosti je nutné ještě kvalifikovat na Debianu Bookworm.
- Byl doplněn návrhový kontrakt izolace rollback workeru v
  [FIREWALL_ROLLBACK_ISOLATION_DESIGN.md](FIREWALL_ROLLBACK_ISOLATION_DESIGN.md): oddělení check-only a budoucí mutační fáze, minimální oprávnění, systemd hardening, IPC, zámky a crash-recovery brány. Check-only procesní supervisor je implementován a používán výchozím IPC handlerem. Systemd entry point a socket/service jednotky jsou rovněž implementovány; jejich syntaxi ověřuje CI na Debianu Bookworm, skutečný socket-activation lifecycle a sandbox však ještě nejsou kvalifikovány.
- První validační stavební blok IPC je implementován v `lib/firewall_rollback_ipc.py`: striktní check-only JSON požadavek s limitem 4096 bajtů, přesnou sadou polí a kanonickým UUID; negativní testy jsou v `tests/test_firewall_rollback_ipc.py`. Odpovědní obálka i čtyřbajtové length-prefixed rámování jsou rovněž
implementovány a pokryty negativními testy. Jde stále pouze o čisté funkce:
Kernelové čtení `SO_PEERCRED` a explicitní UID/GID allow-check jsou
implementovány jako čisté validační funkce a mají pozitivní i negativní testy.
IPC knihovní vrstva nyní obsahuje `handle_check_only_connection()` i `serve_check_only_listener()`: handler zpracuje jedno již přijaté AF_UNIX spojení a listener obsluhuje sekvenční accept loop nad již otevřeným socketem. Jsou implementovány konečné timeouty, kernelové UID/GID ověření, omezené rámování a fail-closed chování. Produkční bind/listen zajišťuje vypnutá systemd socket jednotka; skutečný systemd runtime lifecycle zatím nebyl ověřen. Jednotky nejsou instalací povolovány ani spouštěny.
- Přidána `validate_systemd_unix_listener()`: ověří již otevřený systemd AF_UNIX stream listener podle typu, stavu LISTEN a přesné pevně očekávané cesty. Funkce sama nečte `LISTEN_*`, neotevírá deskriptory, nepřijímá spojení ani nevytváří socket; jde o bezpečný validační krok před budoucím accept loopem. Testy pokrývají správný listener, chybnou cestu, relativní cestu a datagram.
Nyní jsou doplněny streamové helpery `receive_ipc_frame()` a `send_ipc_frame()` s opakovaným částečným čtením/zápisem, odmítnutím EOF a socketových chyb. `serve_check_only_listener()` zajišťuje sekvenční accept loop s konečným timeoutem, řízeným ukončením a izolací chyb klienta. `validate_systemd_socket_path()` pouze kontroluje existující socket a bezprostřední adresář přes `lstat`, vlastníka a přesná práva; nic nevytváří ani nemění. Zbývá runtime ověření socket activation, ověření celé cesty v reálném systemd prostředí a kvalifikace sandboxu na Debianu Bookworm.
- Firewall apply a mutující rollback worker zatím nejsou povoleny ani
  implementovány. Check-only worker, procesní supervisor, durable progress a
  restart recovery jsou implementovány a pokryty CI. Preflight ani planner nic
  neaplikují, nemění journal a neautorizují mutaci; zbývá runtime kvalifikace systemd služby a sandboxu a samostatný návrh mutačního lifecycle.
- Nasazení a provozní testy na cílovém FUTRO S930 jsou samostatnou akceptační
  etapou; úspěšné CI samo o sobě neznamená ověření na hardwaru.

## Architektonický směr

router-control musí podporovat více backendů pro stejnou oblast, pokud je
Linux nabízí a lze je bezpečně integrovat. Správce si volí preferovanou
technologii; projekt nesmí jednu možnost prosazovat jako jedinou. Detekce
existující konfigurace je read-only, instalace chybějících nástrojů i migrace
backendu vyžadují samostatné potvrzení. Společný model, adaptéry a jejich
stav jsou popsány v [BACKEND_SELECTION.md](BACKEND_SELECTION.md).

router-control je administrační a bezpečnostní nadstavba nad standardními
linuxovými nástroji a službami, nikoli náhrada jejich síťových/datových rovin.
Má sjednocovat konfiguraci, validaci, diagnostiku, oprávnění, audit, zálohování
a bezpečné řízení již existujících komponent.

- Preferovat standardní Debian/Linux balíčky a jejich nativní konfigurační
  formáty a rozhraní (např. nftables, iproute2, dnsmasq, systemd, WireGuard).
- Před použitím ověřit dostupnost, verzi a podporované schopnosti nástroje.
- Chybějící závislost jasně označit; případnou instalaci nabídnout jako
  samostatný, explicitně potvrzený krok. Žádné tiché instalace.
- Nezavádět druhou implementaci funkce, kterou spolehlivě poskytuje systémový
  nástroj. router-control má nástroje bezpečně koordinovat, nikoli s nimi
  soupeřit.
- Zachovat oddělené vlastnictví konfigurací a firewallových objektů; cizí
  konfigurace a pravidla nikdy nepřebírat ani nepřepisovat bez explicitního
  návrhu a schválení.
- Selhání volitelné komponenty nesmí narušit základní směrování paketů.
- GUI, terminálové menu i budoucí API musí používat stejnou validační,
  autorizační a provozní logiku.

## Plán verzí

### 0.5.x – firewall a bezpečné transakce (probíhá)

- Dokončit striktní allowlist podporovaných nftables objektů a výrazů.
- První read-only canonicalizer a unit testy úzkého allowlistu pro tabulku,
  regular chain a podporované výrazy jsou implementované. Nejde o restore.
- Byla schválena varianta A vlastnického markeru na přesném prvním baseline
  pravidle neaktivního chainu. Renderer, ownership inspector, snapshot,
  fingerprint a restore allowlist používají tento model.
- Integrační test na Debian Bookworm/nftables 1.0.6 nyní v CI úspěšně ověřuje
  přesný `rule.comment`, conntrack JSON pole a TCP destination-port set v
  izolovaném network namespace. Test nezasahuje hostitelský firewall.
  Ověřené různé tvary JSON (conntrack pole versus portový `set` objekt)
  jsou popsány v [NFTABLES_JSON_COMPATIBILITY.md](NFTABLES_JSON_COMPATIBILITY.md).
  Restore worker zůstává blokovaný.
- Integrační test v izolovaném network namespace na Debian Bookworm /
  nftables 1.0.6 ověřuje skutečný JSON výstup rendereru pro ownership marker,
  conntrack, TCP portový set, ICMP a ICMPv6. Následně vytváří snapshot,
  sestaví úzký atomický restore batch, aplikuje jej pouze v izolovaném
  namespace a ověří kanonický round-trip vlastněné tabulky.
- Striktní canonicalizer a restore batch jsou implementované pouze pro
  podporovaný allowlist. Batch umí nahradit výhradně
  `inet router_control_zones` v jedné nft transakci; nevykonává se mimo
  explicitní testovací prostředí. Další nftables verze je nutné samostatně
  kvalifikovat.
- Read-only rollback planner umí připravit oba předchozí stavy: odstranění
  tabulky, která před transakcí neexistovala, nebo atomickou obnovu dříve
  vlastněné tabulky. Vrací pouze inertní data; nic nespouští a nepovoluje
  mutaci.
- Read-only preflight ověřuje journal, snapshot, transakční identitu, důvod
  rollbacku proti boot ID a systémovému času, čerstvý fingerprint a dávku přes
  `nft -c`. Výstup výslovně ponechává `rollback_worker_ready=false`.
- Check-only worker nyní běží v samostatném `spawn` procesu přes pevný supervisor; výchozí IPC handler tuto izolovanou cestu používá. Odpověď je omezena na 1 KiB a timeout potomka je omezený; chyby končí `failed_locked` bez úniku diagnostiky. Nejde o sandbox ani systemd službu.
- Testy ověřují timeout a ukončení potomka, nadlimitní/neplatnou odpověď, pád procesu a fail-closed výsledek. CI #1026 ověřilo unit testy, sestavení release archivu a Debian Bookworm/nftables namespace test.
- Po potvrzeném ukončení potomka supervisor pod transakčním zámkem uzavře osiřelý check-only záznam CHECK_STARTED jako FAILED_LOCKED; terminální záznamy nemění a nikdy neopakuje operaci. Při restartu supervisor ověří PID, procfs starttime a boot ID: chybějící či znovu použitý PID nebo předchozí boot uzavře jako FAILED_LOCKED; živý odpovídající proces ponechá beze změny. Nečitelný důkaz znamená fail-closed. Tato obnova se týká výhradně check-only fáze.
- Zbývá samostatně navrhnout a bezpečnostně posoudit mutující rollback lifecycle: bezpečné spuštění batch/odstranění pod společným transakčním zámkem, opakované ověření vlastnictví a fingerprintu, ověření výsledku, trvalý záznam průběhu, crash recovery mutující operace, idempotence, souběh, omezené provedení a testy v disposable network namespace. Vedle toho zbývá systemd integrace a kvalifikace sandboxu pro současný check-only endpoint.
- Teprve po nezávislém ověření workeru zvažovat zapojení do transakčního
  koordinátoru. Žádné `flush ruleset`, změny cizích tabulek ani implicitní
  převzetí cizích pravidel.
- Firewall se nesmí stát aktivním dříve, než projdou bezpečnostní brány a
  akceptační testy.

### Bezpečnost doplňků a dodavatelského řetězce – průřezová priorita

- Aktuální `router-menu` načítá `modules/extra/*.sh` pomocí Bash `source`
  uvnitř procesu běžícího jako root. Každý načtený doplněk tak získá stejná
  oprávnění jako celé menu; `DISABLED_MODULES` není sandbox.
- Do dokončení izolovaného běhového modelu nepodporovat neprověřené doplňky
  třetích stran, automatické stahování ani vzdálenou instalaci modulů.
- Implementována kontrola vlastníka, oprávnění, typů souborů, symlinků/hardlinků,
  bezpečných cest a lokální SHA-256 manifest všech doplňků v `config/extra-modules.sha256`.
  Loader odmítá změněné, chybějící i nemanifestované soubory; manifest není podpis.
- Další krok: před povolením doplňků třetích stran zavést podepsaný release manifest
  (Ed25519), důvěryhodný veřejný klíč, kontrolu hashů a kompatibility,
  revokaci/rotaci klíčů, staging instalaci a auditní log.
- Podpis a hash ověřují původ/integritu, nikoli neškodnost kódu. Cizí shellové
  doplňky se proto nesmějí načítat přes `source` v root procesu.
- Cílový model: samostatný neprivilegovaný proces, výchozí read-only,
  systémová izolace a pouze úzké oprávněné požadavky přes broker/RBAC.
  Žádný obecný root shell ani tichý fallback při selhání izolace.
- Doplnit code review, CI bezpečnostní kontroly, SBOM, build provenance,
  negativní testy kompromitovaného modulu a testy revokace.
- Podrobnosti jsou v [MODULE_TRUST_SECURITY.md](MODULE_TRUST_SECURITY.md).

### 0.6.x – DHCP a DNS

- Dokončit správu DHCPv4 a DNS přes dnsmasq.
- Bezpečná validace konfigurace, zálohování před změnou a ověřený návrat.
- Správa rozsahů, rezervací, lokálních DNS záznamů a diagnostika pronájmů.
- IPv6 DHCP/RA/DNS funkce pouze po samostatném návrhu a testech.
- Selhání DHCP/DNS nesmí poškodit základní WAN/LAN routování.

### 0.7.x – VLAN, VPN a základní bezpečnost

- Dokončit bezpečné řízení VLAN a jejich vazeb na WAN/LAN zóny.
- VPN pro vzdálenou správu (primárně WireGuard), správa peerů a omezení
  oprávnění; vzdálená správa nesmí být jedinou cestou obnovy.
- IPv6 forwarding, RA/DHCPv6 a IPv6 firewall včetně testů dual-stack provozu.
- **fail2ban jako základní podporovaná ochrana** proti opakovaným neúspěšným
  přihlášením.
- **CrowdSec jako pozdější volitelný doplněk**, nikoli povinná závislost.
  Všechny bezpečnostní nástroje musí mít oddělené vlastnictví nftables pravidel
  a nesmí přepisovat pravidla router-control ani ohrozit routování.

### 0.8.x – monitoring, zálohování a údržba

- **Volitelné DNS filtrování domén a kategorií (policy-based filtering)** pro
  domácnosti, školy, firmy, knihovny a další instituce:
  - vlastní denylist/allowlist domén a spravované seznamy kategorií (např.
    malware/phishing, reklama a trackery, dospělý obsah); žádný pevný
    univerzální seznam nebude povinný;
  - samostatné profily pravidel přiřaditelné k LAN/VLAN, klientům nebo
    skupinám zařízení, včetně časových plánů;
  - jasná priorita výjimek, náhled změn, validace, audit změn a možnost
    rychlého vypnutí filtrování bez zásahu do běžného routování;
  - integrace přes podporovaný DNS backend (nejprve dnsmasq; další backendy
    jen přes společné rozhraní a po ověření kompatibility);
  - zdroje kategoriálních seznamů musí být konfigurovatelné, licenčně
    prověřené, aktualizované bezpečně a s možností připnout verzi/hash;
  - výchozí režim bude vypnutý; změny pravidel vyžadují oprávnění správce.
- DNS filtrování není plnohodnotný webový filtr: klient může pravidla obejít
  vlastním DNS, DoH/DoT, VPN, přímou IP adresou nebo jinou cestou. Případné
  omezení těchto cest musí být samostatná, transparentní síťová politika
  s výjimkami a nesmí se tvářit jako zaručené filtrování obsahu HTTPS.
- Bezpečné selhání DNS filtru, logování s ohledem na soukromí, limity
  velikosti seznamů a testy výkonu budou součástí akceptačních kritérií.


- Pokračovat v bezpečném aktualizátoru a dodavatelském řetězci: podepsané
  release, SBOM, provenance, rotace/revokace klíčů a bezpečný recovery postup.
- Vzdálený katalog doplňků zůstává blokován do dokončení izolovaného modelu
  popsaného v `MODULE_TRUST_SECURITY.md`.

- Rozšířit diagnostiku, monitoring, přehledy a notifikace (lokální události,
  následně e-mail/webhook).
- Dokončit úplné zálohování a obnovu konfigurace i potřebných systémových
  nastavení s ověřením integrity a bezpečným návratem.
- Volitelná integrace Dockeru; Docker nesmí být povinný pro funkci routeru.
- **Bezpečný aktualizátor router-control**:
  - kontrola aktualizací pouze pro čtení a explicitní potvrzení instalace;
  - důvěryhodný zdroj a kryptograficky podepsaný release manifest;
  - ověření podpisu, hashů, platformy a kompatibility;
  - kontrola archivu proti path traversal, symlinkům a speciálním souborům;
  - příprava mimo aktivní instalaci, záloha programu, atomické přepnutí,
    health check a ověřený rollback/recovery;
  - výpadek serveru, DNS nebo TLS nesmí ovlivnit forwarding;
  - aktualizace router-control bude striktně oddělena od aktualizace Debianu
    a nikdy sama nespustí obecný `apt upgrade`.
- Aktualizátor se nesmí instalovat automaticky jako výchozí režim. Jeho
  bezpečnostní kontrakt je popsán v
  [UPDATE_SECURITY_MODEL.md](UPDATE_SECURITY_MODEL.md); implementace zatím
  není hotová.

### 0.9.x – integrace a příprava vydání 1.0

### Volitelný bezpečnostní auditor / penetrační testy

- Před vydáním 1.0 zařadit bezpečnostní akceptační test hotového router-control a jeho výchozí konfigurace.
- Nejprve pasivní audit konfigurace, závislostí a vystavených služeb; následně kontrolované aktivní testy výhradně proti explicitně schválenému vlastnímu cíli a v definovaném rozsahu (Rules of Engagement).
- Aktivní testy poběží odděleně od administračního procesu, ideálně na samostatném testovacím stroji nebo v izolovaném sandboxu; nikdy přímo jako root modul na routeru.
- Výchozí režim bude read-only / neinvazivní; exploitační testy, změny konfigurace a opravy budou vyžadovat samostatné potvrzení správce.
- Výstupem bude auditní report s důkazy, závažností, dopadem, doporučenou opravou a možností opakovaného ověření.
- Decepticon a podobné nástroje jsou kandidáti k vyhodnocení, nikoli schválená závislost. Před použitím ověřit licenci, bezpečnost sandboxu, spotřebu prostředků, síťovou izolaci a práci s citlivými daty.
- Rozsah, laboratorní pravidla, požadované důkazy a akceptační brána penetračního testu jsou závazně popsány v [SECURITY_TESTING.md](SECURITY_TESTING.md). Plný exploitační test je povolen v izolované laboratoři s testovacími daty; ne na produkčním routeru.
- Žádné automatické testování cizích systémů, veřejných adres ani sousedních zařízení bez výslovného oprávnění jejich vlastníka.


- Integrovat moduly přes společné konfigurační a autorizační rozhraní.
- Dokončit RBAC a broker pro všechny podporované změnové operace.
- Regresní, integrační, bezpečnostní a recovery testy; testy po restartu
  a při výpadcích služeb.
- Ověřit instalační a aktualizační postup, zálohy, obnovu a diagnostiku.
- Provést akceptační testování na cílovém FUTRO S930 a zdokumentovat omezení.
- Připravit společné API/core pro terminálové a webové rozhraní.
- Před zahájením závěrečné integrace 0.9.x a příprav webového GUI bude
  zadavatel výslovně a s předstihem upozorněn. Přechod do 1.0 není automatický.

### 1.0.0 – první verze s webovým administračním rozhraním

- Responzivní webové GUI pro PC i mobilní zařízení.
- GUI bude používat stejné core, konfiguraci, validaci, RBAC a broker jako
  terminálové menu; nebude obsahovat paralelní implementaci síťových operací.
- Správa stavu routeru, WAN/LAN, DHCP/DNS, firewallu, VLAN, VPN, uživatelů,
  záloh, aktualizací, diagnostiky a notifikací podle dokončených oprávnění.
- Správa volitelných modulů `modules/extra/` přímo v administračním rozhraní,
  včetně bezpečného zapínání/vypínání. Základní moduly zůstanou povinné.
- Vydání 1.0 až po dokončení akceptačních bran; samotné zobrazení webového UI
  není důvodem k označení projektu jako 1.0.

## Etapa po 1.0

- AI asistent s lokálním modelem v LAN (např. RPi5 nebo výkonnější server),
  vzdáleným API nebo hybridním režimem.
- AI smí analyzovat, diagnostikovat a navrhovat; nesmí být autonomním správcem,
  dostat obecný shell ani přístup k tajným údajům. Každou změnu musí nezávisle
  validovat core a výslovně schválit správce.
- Správa více routerů, pokročilé dashboardy a grafy, automatizace a reakce
  na události.
- Integrace Prometheus/Grafana, rozšíření VPN a případně high availability.
- CrowdSec a další bezpečnostní integrace zůstanou volitelné.

## Trvalé architektonické zásady

- Volitelné služby (Docker, monitoring, VPN, notifikace, AI a CrowdSec) nesmí
  být podmínkou základního směrování paketů.
- Chyba aktualizátoru ani nedostupnost internetu nesmí změnit firewall,
  síťovou konfiguraci nebo zastavit forwarding.
- Každá změnová operace musí mít validaci, jasně vymezené vlastnictví,
  auditovatelný výsledek a bezpečný postup při chybě.
- Nikdy neupravovat cizí nftables objekty ani nepoužívat `flush ruleset`.
