# Bezpečný aktualizační mechanismus router-control

Tento dokument stanovuje návrh budoucí aktualizace samotného projektu router-control.
Nejde o implementaci aktualizačního klienta a žádná část tohoto dokumentu neopravňuje
k automatické instalaci nebo změně síťové konfigurace.

## Rozsah

Aktualizátor router-control a aktualizace operačního systému jsou dvě oddělené
operace. Aktualizátor projektu nesmí automaticky spouštět obecný `apt upgrade`,
měnit Debian, firmware, kernel ani libovolné systémové balíčky. Správa OS může
být později nabídnuta jako samostatná funkce s vlastním souhlasem správce.

## Důvěryhodný zdroj a ověření

- Vydání se získává pouze z nakonfigurovaného důvěryhodného zdroje projektu.
- Release manifest musí být kryptograficky podepsán klíčem projektu.
- Podpis manifestu se ověřuje proti veřejnému klíči instalovanému důvěryhodným
  instalačním balíčkem; veřejný klíč nesmí být stažen spolu s aktualizací jako
  jediný zdroj důvěry.
- Manifest určuje verzi, podporovanou platformu, minimální verzi aktualizátoru,
  SHA-256 a přesný název artefaktu.
- Kontrolní součet ověřuje obsah staženého artefaktu, ale nenahrazuje podpis.
- Neplatný podpis, hash, manifest, neznámý klíč, downgrade nebo nepodporovaná
  platforma znamenají odmítnutí aktualizace.

## Bezpečný instalační postup

1. Aktualizátor stáhne manifest a artefakt do dočasného adresáře s právy pouze
   pro root. Cesta nesmí být symbolický odkaz ani cizí soubor.
2. Ověří podpis manifestu, hash artefaktu, verzi, platformu a požadavky.
3. Bez spuštění obsahu provede kontrolu archivu: odmítne absolutní cesty,
   traversal (`..`), symlinky/hardlinky mimo povolený model, speciální soubory,
   duplicitní cesty a neočekávané položky.
4. Vytvoří a ověří zálohu současné instalace a metadat verze. Záloha konfigurace
   routeru zůstává samostatná; nesmí být nahrazena zálohou programu.
5. Rozbalí balíček do nového verzovaného adresáře. Aktivní instalaci nepřepisuje
   souborem po souboru.
6. Provede offline kontrolu obsahu, oprávnění, syntaxe a kompatibility.
7. Přepnutí aktivní verze proběhne atomicky přes spravovaný ukazatel/cestu,
   pouze pokud je pro daný souborový systém ověřena atomická operace.
8. Provede omezený post-update health check. Aktualizace nesmí automaticky
   aplikovat síťové, firewallové ani WAN změny.
9. Při chybě vrátí předchozí programovou verzi a ověří návrat. Pokud návrat
   nelze prokázat, ponechá systém ve stavu vyžadujícím zásah správce a oznámí
   přesnou příčinu; nesmí předstírat úspěšný rollback.

## Správcovská kontrola

- Kontrola dostupných aktualizací je read-only a nesmí nic instalovat.
- Instalace vyžaduje výslovné potvrzení oprávněného správce.
- Bezpečnostní aktualizace mají jasně označenou závažnost, rozsah změn,
  požadavek restartu a případný dopad na služby.
- Automatické stahování může být později volitelné; automatická instalace
  nesmí být výchozí.
- Uživatel musí mít možnost zobrazit poznámky k vydání a odložit aktualizaci.
- Aktualizátor nesmí vyžadovat ani vypisovat PPPoE, VPN nebo jiné tajné údaje.

## Oddělení od provozu routeru

Aktualizace nesmí být podmínkou routování paketů. Selhání kontroly aktualizací,
DNS, TLS, vzdáleného serveru nebo aktualizační služby nesmí změnit aktivní síť,
firewall ani zastavit forwarding. Aktualizace nesmí restartovat síťové služby
bez samostatného, konkrétního a potvrzeného důvodu.

## Budoucí testy před nasazením

Povinné negativní testy zahrnou chybný podpis/hash, pozměněný manifest,
downgrade, nepodporovanou platformu, poškozený archiv, path traversal,
symlink/hardlink útoky, přerušení stahování, plný disk, výpadek napájení
v každé fázi, neúspěšný health check, neúspěšný rollback a souběžně spuštěné
aktualizace. Testy musí prokázat, že původní verze zůstane použitelná nebo že
systém bezpečně přejde do jasně označeného recovery stavu.

## Stav

Pouze architektonický kontrakt. Aktualizační klient, podepisování release,
manifest, atomické přepínání verzí, rollback aktualizace a UI nejsou
implementovány. Tento dokument není příslibem, že je současný release již
podepsaný nebo že podporuje aktualizaci z menu.
