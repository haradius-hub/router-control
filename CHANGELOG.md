# Změny

## 0.3.1

- Oddělení povinných základních modulů v `modules/` od volitelných doplňků v `modules/extra/`.
- Základní moduly se načítají pevně; `DISABLED_MODULES` ovlivňuje pouze doplňky.
- Oprava načítání čtyř doplňků: interfaces, ssh, backup_verify a sysctl.
- SHA-256 soubory pro nově vytvořené zálohy i předobnovovací archivy.
- Ověření SHA-256 před obnovou; starší archivy bez kontrolního součtu vyžadují výslovné potvrzení.
- Přísnější kontrola archivů před obnovou: odmítnutí cest mimo `etc/`, odkazů a speciálních souborů.
- Linuxový balicí skript s kontrolou syntaxe, statickými testy, ověřením archivu a SHA-256.
- Základní dokumentace, statické testy a GitHub Actions CI.
