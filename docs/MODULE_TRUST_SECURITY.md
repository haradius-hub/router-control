# Bezpečnost doplňků a ochrana dodavatelského řetězce

## Důvod

Incident Anacronu (CVE-2026-159651) ukázal, že i běžný systémový balíček
může obsahovat úmyslně vložená zadní vrátka. Postižené byly verze Anacronu
2.3-46 až 2.3-53; Debian vydal opravenou verzi 2.3-53.1. Za určitých
lokálních podmínek mohl škodlivý kód spustit payload s právy root.

## Kritické omezení současného router-control

Současný `router-menu` načítá `modules/extra/*.sh` pomocí Bash `source`.
Menu běží jako root, takže načtený doplněk získá stejná oprávnění jako celé
router-control. `DISABLED_MODULES` pouze vypíná načítání; není to sandbox.

- SHA-256 dokládá shodu obsahu, nikoli jeho původ nebo bezpečnost.
- Digitální podpis dokládá původ od držitele klíče a integritu, nikoli
  neškodnost podepsaného kódu.
- Root-owned soubory a práva chrání před částí lokálních útoků, nikoli před
  kompromitovaným vývojářem, vydáním nebo podpisovým klíčem.
- Současný systém nemá sandbox shellových doplňků ani ověřování jejich podpisů.

**Do dokončení izolovaného běhového modelu nepodporovat neprověřené doplňky
třetích stran, automatické stahování ani vzdálenou instalaci modulů.**

## Cílová ochrana

### Původ, integrita a instalace

- Každý distribuovaný doplněk musí být součástí podepsaného release manifestu
  s ID, verzí, kompatibilitou, seznamem souborů a SHA-256.
- Manifest bude podepsán Ed25519 klíčem projektu. Veřejný ověřovací klíč musí
  být součástí důvěryhodné instalace, ne stažen spolu s manifestem.
- Před instalací i aktivací se ověří podpis, hash, úplnost, verze a kompatibilita.
  Neznámý klíč, downgrade, pozměněný soubor nebo neplatný podpis znamená odmítnutí.
- Musí existovat bezpečná rotace a revokace klíčů; důvěra nesmí záviset pouze
  na manifestu podepsaném klíčem, který má být právě odvolán.
- Instalace proběhne do staging adresáře a následně atomickým přepnutím.
  Odmítnou se symlinky, hardlinky, speciální soubory, absolutní cesty,
  path traversal, duplicitní a nemanifestované položky.
- Adresáře a soubory musí mít ověřeného vlastníka a bezpečná oprávnění.
  Všechny pokusy o instalaci, ověření, odmítnutí a aktivaci se auditují.

### Izolace vykonávání – nejdůležitější ochrana

Podepsaný Bash skript spuštěný přes `source` v root procesu stále může dělat
vše, co může dělat router-control. Podpis tedy nenahrazuje sandbox.

- Shellové doplňky třetích stran se nikdy nesmějí `source` do root procesu.
- Cílový model spouští doplněk jako samostatný neprivilegovaný proces,
  standardně pouze pro čtení.
- Přístup k síti, souborům, procesům a systémovým prostředkům je zakázán,
  pokud není konkrétně povolen.
- Privilegované operace mohou probíhat jen přes existující broker s úzkým
  allowlistem, ověřením identity modulu, RBAC, parametrů a potvrzení správce.
  Žádný obecný root shell.
- Využijí se mechanismy Debianu/systemd: samostatný UID, NoNewPrivileges,
  ProtectSystem, PrivateTmp, omezení capabilities, adresových rodin a
  systémových volání. Konkrétní profil musí projít testy.
- Pokud izolaci nelze zajistit, modul se nespustí. Žádný fallback na root source.

### Kontrola dodavatelského řetězce

- Code review a automatické testy každého nového či změněného modulu.
- CI kontroly nebezpečných konstrukcí, závislostí, oprávnění a deklarovaných
  schopností. Statická analýza je pomocná, nikoli důkaz bezpečnosti.
- SBOM, verze nástrojů, build metadata a ověřitelná provenance vydání.
- Kde je to možné, reprodukovatelné buildy.
- Závislosti pouze z důvěryhodných repozitářů; žádné tiché stahování binárek
  z náhodných URL.
- Možnost revokovat kompromitovaný modul bez jeho spuštění.

## Etapy implementace

1. **Dokumentace a omezení důvěry – hotovo:** threat model výslovně uvádí,
   že source znamená plná root oprávnění; neprověřené ani vzdáleně instalované
   doplňky nejsou podporovány.
2. **První kontrola loaderu – implementováno, CI úspěšné:** před každým
   root-level source se kontroluje běžný soubor, vlastník UID 0, zákaz
   group/world write, hardlinků a symlinků, bezpečnost adresářů a umístění
   přímo v modules/extra/. Kontrola při problému doplněk odmítne (fail closed).
   Nejde o sandbox ani ověření obsahu; soubory musí být nadále důvěryhodné.
3. **Lokální integritní manifest – implementováno:** `config/extra-modules.sha256`
   obsahuje SHA-256 všech doplňků. Loader před načtením ověřuje přesnou množinu
   souborů, formát a duplicity manifestu, vlastníka/oprávnění a hash každého
   doplňku. Při nesouladu modul odmítne (fail closed). Jde o lokální kontrolu
   proti náhodné či nekoordinované změně, nikoli kryptografické ověření původu.
4. **Další krok před doplňky třetích stran:** podepsaný manifest Ed25519,
   důvěryhodný klíč, správa/rotace/revokace klíčů, staging instalace a audit.
5. **Před vzdáleným katalogem:** izolovaný neprivilegovaný proces a broker;
   žádný cizí shellový kód v root procesu.
6. **Před 1.0:** bezpečnostní review celého toku od získání zdroje po instalaci,
   spuštění, aktualizaci a odebrání modulu. Prokázat, že kompromitovaný doplněk
   nemůže měnit firewall, síť, tajemství ani systémové soubory mimo výslovně
   autorizované operace.

## Co ochrana nezaručuje

Podpis, hash, code review, statická analýza ani sandbox nejsou samostatně
absolutní zárukou. Podpis neprokazuje neškodnost; hash bez důvěryhodného
podpisu neprokazuje původ. Zranitelnost kernelu nebo sandboxu může izolaci
obejít. Proto se minimalizují oprávnění a udržuje celý Debian.

## Stav

Kontrola filesystemu a lokální SHA-256 manifest jsou implementovány v
`lib/extra_module_guard.py` a používají se loaderem před každým načtením doplňku.
Manifest je uložen v `config/extra-modules.sha256`; chybějící, pozměněný nebo
nemanifestovaný doplněk je odmítnut. Doplňky se však stále
načítají přes Bash `source` v root procesu: kontrola neověřuje neškodnost
kódu a není sandbox. Neprověřené doplňky třetích stran proto zůstávají
nepodporované. Shell nedokáže odstranit veškeré TOCTOU riziko; praktická
ochrana závisí také na root-owned adresářích a souborech bez zápisu pro
skupinu/ostatní. Manifest není podepsaný: útočník s možností změnit zároveň manifest i moduly
může hashe přepočítat. Další krok je podepsaný release manifest Ed25519 a
nezávisle důvěryhodný ověřovací klíč.
