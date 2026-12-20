# Změny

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
