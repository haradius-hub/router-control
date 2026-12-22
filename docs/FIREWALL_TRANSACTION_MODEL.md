# Model bezpečné transakce zónového firewallu

**Stav: návrhová specifikace – žádná aplikační ani rollback funkce zde není implementována.**
Tato specifikace je závazný bezpečnostní kontrakt pro budoucí implementaci. Nejde o návod k ručnímu spuštění příkazů na routeru.

## 1. Rozsah vlastnictví

Router-control smí v první implementované etapě spravovat pouze jediný přesně
pojmenovaný objekt:

- rodina: `inet`
- tabulka: `router_control_zones`

Nesmí používat `flush ruleset`, `flush table` nad cizí tabulkou ani mazat
nebo přepisovat cizí chainy, pravidla, sety, mapy či jiné objekty.

Samotná shoda názvu tabulky **není důkaz vlastnictví**. Budoucí implementace
musí ověřit strojově čitelný vlastnický marker a verzi schématu. Marker musí
být součástí spravované tabulky a musí odpovídat očekávanému formátu. Chybějící,
neznámý nebo rozporný marker znamená odmítnutí převzetí. Automatické
adoptování již existující tabulky není dovoleno.

Vlastnický marker není bezpečnostní hranice proti rootovi ani jinému správci
systému; je to ochrana proti náhodnému zásahu do cizí konfigurace.

## 2. Kontrola kompatibility prostředí

Před přípravou transakce musí kontrola znovu načíst aktuální stav – nesmí
spoléhat na starší dry-run. Musí ověřit:

- existenci všech zónových a administračních rozhraní;
- absenci kolize cílové tabulky, případně správný marker již vlastněné tabulky;
- všechny existující base chainy s hookem `forward`, jejich rodinu,
  tabulku, prioritu a policy;
- že neexistuje neznámý nebo nepodporovaný způsob, jakým by cizí chain
  ovlivnil zamýšlený výsledek;
- že management cesta má úplnou explicitní konfiguraci a lze ji ověřit
  nezávislým klientem.

První bezpečný profil je záměrně konzervativní: pokud existuje jakýkoli
`forward` base chain mimo budoucí ověřený vlastnický rozsah router-control,
transakce se zablokuje. Neúplný nebo neznámý záznam base chainu rovněž
znamená odmítnutí. Pouhý fakt, že lze přidat další base chain, není
důkazem kompatibility. Verdikt `nft -c` ověřuje syntaxi a konzistenci
konfigurace, nikoli síťovou bezpečnost ani dostupnost správy.

Kontrola prostředí a samotné použití pravidel musí být oddělené kroky.
Mezi nimi se může změnit ruleset; před aplikací se proto kontrola opakuje.

### 2.1 Úplnost inventáře chainů (0.5.8)

Read-only preflight kontroluje každý objekt `chain` v JSON výstupu nftables.
Objekt musí být slovník a musí obsahovat neprázdnou identitu `family`,
`table` a `name`. To platí i pro běžné chainy bez hooku. Běžné chainy se
zaznamenají jako součást strukturální kontroly, ale nejsou zaměňovány za base
chainy. Pokud je přítomen `hook`, záznam se navíc validuje jako base chain
včetně textového hooku, celočíselné priority a podporované policy
(`accept`, `drop` nebo neuvedené hodnoty).

Chybně typovaný objekt chain, neúplná identita nebo neúplný base chain
znamená okamžité odmítnutí preflightu. Nesmí se tiše přeskočit a vyhodnotit
jako bezpečné prostředí. Tato kontrola je stále pouze čtecí a nic
neaplikuje ani nemění.

## 3. Transakční stavový automat

Budoucí implementace musí mít explicitní stavy:

1. `PRECHECK` – read-only kontrola politiky, hostitele, vlastnictví a správy.
2. `SNAPSHOT` – atomická záloha přesného obsahu jediného spravovaného objektu
   a metadat transakce.
3. `STAGED` – vytvoření kandidátní konfigurace a její syntaktická kontrola.
4. `ARMED` – nezávislý watchdog pro rollback je aktivní a jeho běh ověřen.
5. `APPLYING` – aplikace jediné omezené nftables transakce.
6. `VERIFYING` – kontrola výsledného rulesetu a čekání na nezávislé potvrzení
   administračního přístupu.
7. `COMMITTED` – správce potvrdil novou, samostatně navázanou administrační
   relaci; watchdog je bezpečně deaktivován.
8. `ROLLING_BACK` / `ROLLED_BACK` – obnova snapshotu a ověření výsledku.
9. `FAILED_LOCKED` – stav nelze bezpečně určit; žádné další automatické
   změny, jasné upozornění a požadavek na lokální konzoli.

Přechod do `APPLYING` je zakázán, pokud snapshot není ověřeně uložen,
watchdog neběží nebo preflight není stále platný. Neznámý stav znamená
fail-closed.

## 4. Snapshot a rollback

Snapshot musí být uložen rootem do adresáře s právy `0700`, soubor s právy
`0600`. Zápis musí být atomický; před použitím se ověřuje typ souboru,
vlastník, oprávnění, identifikátor transakce a kontrolní součet. Snapshot
nesmí obsahovat PPPoE hesla ani jiné nesouvisející tajné údaje.

Rollback smí obnovit výhradně přesný objekt vlastněný router-control.
Nesmí obnovovat celý ruleset a nesmí měnit cizí tabulky. Před obnovou se
znovu ověří vlastnický marker; pokud objekt mezitím převzal nebo změnil jiný
správce, automatická destruktivní obnova se odmítne a přejde se do
`FAILED_LOCKED`.

Rollback musí být idempotentní, logovatelný a ověřitelný. Po obnově se
porovná výsledný obsah spravovaného objektu se snapshotem. Pokud ověření
selže, nesmí program tvrdit, že rollback uspěl.

### 4.1 Snapshot v0.5.9 – omezený rozsah a bezpečné uložení

Implementace `lib/firewall_zones_snapshot.py` vytváří pouze datový snapshot;
neobsahuje obnovu ani příkazy pro změnu nftables. Snapshot smí zachytit
výhradně tabulku `inet router_control_zones` s přesným markerem
`router-control;owner=router-control;schema=1`, nebo výslovně zaznamenat,
že tabulka před transakcí neexistovala. Cizí, neoznačená či neznámá tabulka
je důvodem k odmítnutí.

Při existující vlastní tabulce se ukládají jen její objekty; metainfo a
objekty jiných tabulek se vynechají. Obálka obsahuje SHA-256 nad kanonickým
JSON snapshotu. Kontrolní součet chrání před náhodným poškozením, nikoli
před útočníkem s možností přepsat snapshot i jeho hash.

Ukládání je create-only: existující soubor se nikdy nepřepisuje. Cílový
adresář musí již existovat, být vlastněný očekávaným UID a mít přesná práva
`0700`; soubor má práva `0600`. Zápis probíhá přes dočasný soubor,
`fsync` a atomické vytvoření cílového jména bez přepsání existujícího
souboru. Čtení odmítá symlinky, ne-regulární soubory, nesprávného vlastníka,
práva nebo překročení limitu velikosti.

Tato fáze neprovádí rollback, nemaže tabulku a neaplikuje žádná pravidla.

### 4.2 Kontrola zastarání snapshotu (0.5.10)

Před jakýmkoli budoucím použitím snapshotu musí být pořízen nový read-only
výpis nftables a porovnán přesný stav vlastněné tabulky. Funkce
`verify_snapshot_matches_ruleset` porovnává původní stav (`absent`/`owned`)
a kanonický obsah všech objektů cílové tabulky. Změna objektu nebo ztráta
vlastnického markeru znamená zastaralý snapshot, případně tvrdé odmítnutí,
pokud nelze vlastnictví určit. Změny v cizích tabulkách se do porovnání
nezahrnují, protože snapshot je záměrně omezen na jedinou vlastněnou tabulku.

Tato kontrola je konzervativní: i změna dynamických údajů obsažených v
objektu pravidla může vyvolat nesoulad. Je bezpečnější vyžádat nový snapshot
než riskovat obnovu nad jiným stavem. Výsledek nikdy nepovoluje obnovu
(`restore_allowed=False`) a nic nemění na hostiteli.

## 5. Watchdog a ochrana administrační cesty

Watchdog nesmí být pouze vlákno nebo časovač uvnitř procesu, který provádí
aplikaci. Musí být nezávislý na procesu CLI a přežít jeho pád. Implementace
musí ověřit, že rollback služba/časovač je skutečně aktivní ještě před
aplikací. Chování po restartu systému musí být definováno a otestováno;
nevyřešená transakce se nesmí tiše považovat za potvrzenou.

Konfigurace management cesty (rozhraní, zdrojová síť, protokol, port) je
pouze deklarace. Není důkazem dostupnosti. Po aplikaci musí správce navázat
**nové nezávislé spojení** z očekávané zdrojové sítě a potvrdit transakci
jednorázovým identifikátorem. Původní SSH relace sama o sobě nestačí.
Pokud nelze nové spojení ověřit, watchdog obnoví snapshot. Lokální konzole
může být alternativním explicitním způsobem potvrzení.

Žádná automatická detekce SSH portu nebo management rozhraní se nesmí
považovat za dostatečnou ochranu. Pokud management cesta není výslovně
nastavena a ověřitelná, vzdálená aplikace je zakázána.

## 6. Omezení první implementace

První aplikační verze nebude měnit:

- `INPUT` ani `OUTPUT` chainy;
- cizí nftables tabulky nebo base chainy;
- IP adresy, bridge, VLAN, routy, DNS, DHCP ani PPPoE;
- systémové služby nesouvisející s watchdogem.

Zónový dispatcher smí být připojen pouze v rámci explicitně vlastněné a
ověřené architektury. Pokud stávající firewall neodpovídá podporovanému
profilu, aplikace se odmítne; program se nebude snažit pravidla „nějak“
sloučit.

## 7. Povinné testy před povolením aplikace

- cizí tabulka se stejným názvem bez markeru → odmítnout;
- nesprávný nebo neznámý marker → odmítnout;
- cizí forward base chain / nepodporovaná priorita → odmítnout;
- změna rulesetu mezi preflight a apply → odmítnout a znovu vyžádat kontrolu;
- selhání snapshotu, kontrolního součtu nebo watchdogu → neaplikovat;
- pád procesu v každém stavu od `ARMED` dále → watchdog provede rollback;
- ztráta management spojení nebo chybějící potvrzení → rollback;
- potvrzení pouze původní SSH relací → odmítnout;
- rollback nikdy nesmí měnit cizí tabulku ani volat `flush ruleset`;
- opakovaný rollback musí být bezpečný a idempotentní;
- úspěšný rollback musí být ověřen porovnáním spravovaného objektu.

Do dokončení těchto testů zůstává firewall pouze ve validačním a dry-run
režimu. Tato specifikace sama nic nemění na běžícím systému.
