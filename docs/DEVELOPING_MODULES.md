# Vývoj volitelných modulů router-control

## Kam modul patří

- Povinné funkce patří do `modules/` a načítají se pevně. Nelze je vypnout.
- Nezávislé a nepovinné funkce patří do `modules/extra/`. Soubory se načítají automaticky abecedně při startu `router-menu`.

Název souboru bez přípony `.sh` je identifikátor modulu. Používejte pouze písmena ASCII, číslice, podtržítko a pomlčku, například `port_monitor.sh`.

## Minimální kostra

```bash
#!/usr/bin/env bash
# Stručný popis účelu modulu.
set -u

my_extra_action() {
    local output
    output="$(ip -brief link show 2>&1)" || {
        whiptail --title "${TITLE:-Router Control} - Chyba" --msgbox "$output" 10 72
        return 1
    }
    whiptail --title "${TITLE:-Router Control} - Přehled portů" \
        --scrolltext --msgbox "$output" 20 76
}

MENU_ENTRIES+=("port_monitor|Přehled síťových portů|my_extra_action")
```

Uložte například jako `modules/extra/port_monitor.sh`. Po dalším spuštění menu se objeví v nabídce **Rozšířené moduly**.

## Rozhraní modulu

Modul je Bash soubor načítaný příkazem `source`, nikoli samostatný proces. Proto:

1. Definujte funkce s jedinečnými názvy; nekolidujte s funkcemi core ani jiných doplňků.
2. Přidejte jednu nebo více položek do pole `MENU_ENTRIES` ve tvaru `id|popisek|funkce`.
3. Identifikátor položky udržujte jedinečný a bez znaku `|`.
4. Funkce spouštějte až po výběru uživatelem; při načtení souboru neprovádějte změny systému.
5. Používejte existující proměnné konfigurace jen pokud jsou zdokumentované. Nezapisujte do nich při načtení.
6. Vstupy ověřujte a při chybě skončete bezpečně. Nezpracovávejte uživatelský vstup přes `eval`.
7. Změny s dopadem na síť, firewall, účty nebo služby vyžadují jasné potvrzení, předběžnou kontrolu a bezpečný rollback. Doplňkový modul nesmí obcházet broker ani RBAC.
8. Nezapisujte tajemství do logů, terminálu ani argumentů příkazové řádky.
9. Zachovejte kompatibilitu s Bash 4+ a Debianem 12. Volitelné externí nástroje nejprve detekujte pomocí `command -v`.
10. Modul nesmí být závislostí běžného směrování; jeho chyba nesmí shodit celé menu.

## Testování a zařazení

- Ověřte syntaxi: `bash -n modules/extra/port_monitor.sh`.
- Ověřte, že modul při pouhém načtení nic nemění.
- Ověřte funkci s chybějícím volitelným nástrojem a s neplatným vstupem.
- Přidejte statické/unit testy podle povahy modulu a zahrňte soubory do `build-release.sh`, pokud nejsou automaticky pokryté adresářem.
- Ověřte, že modul lze vypnout v **Správa volitelných modulů** a po novém spuštění se nenačte.

## Aktualizace lokálního manifestu

Každá změna, přidání nebo odebrání souboru `modules/extra/*.sh` vyžaduje
odpovídající aktualizaci `config/extra-modules.sha256`. Po dokončení změn
přepočítejte celý seznam z kořene projektu:

```bash
(
  cd modules/extra
  sha256sum -- *.sh > ../../config/extra-modules.sha256
)
```

Manifest musí obsahovat pouze názvy souborů přímo v `modules/extra/` a
zůstat root-owned bez zápisu pro skupinu/ostatní v nainstalovaném systému.
Před commitem ověřte, že loader všechny doplňky přijme. Pokud se manifest
neaktualizuje, změněné doplňky budou při startu odmítnuty. Tento lokální
manifest není podepsaný a nechrání před útočníkem, který může současně měnit
moduly i manifest.

## Bezpečnostní upozornění

Moduly se načítají pomocí Bash `source` s oprávněními procesu `router-menu` (v současnosti root). Kód doplňku má tedy stejná oprávnění jako celé menu. Před načtením nyní loader provádí fail-closed kontrolu přes `lib/extra_module_guard.py`: ověřuje umístění, běžný typ souboru, vlastníka UID 0, oprávnění adresářů/souboru a odmítá symlinky i hardlinky. Při neúspěchu doplněk nenačte. Tato kontrola není sandbox ani kontrola bezpečnosti samotného kódu. Do `modules/extra/` proto instalujte pouze důvěryhodný, zkontrolovaný kód. Možnost vypnutí modulu není bezpečnostní sandbox.

**Důležité:** současný projekt nepodporuje bezpečné spouštění nedůvěryhodných ani komunitních doplňků. Hash souboru sám o sobě neprokazuje původ ani neškodnost. Podpis budoucího balíčku ověří původ a integritu, ale není sandbox. Shellové doplňky třetích stran se nesmějí načítat přes `source` do root procesu. Před jejich podporou musí vzniknout samostatný neprivilegovaný běhový proces a úzké rozhraní k brokeru. Podrobnosti jsou v [MODULE_TRUST_SECURITY.md](MODULE_TRUST_SECURITY.md).
