# Kalendář svátků a Easter Eggů

Volitelný doplněk modules/extra/easter_eggs.sh přidává do nabídky rozšířených
modulů položku **Svátky a Easter Eggy**. Po otevření zobrazí dnešní tematickou
hlášku a nejbližší příležitost v následujících 30 dnech.

## Kalendář

Kalendář je offline a používá místní systémové datum. Obsahuje české státní
svátky a vybrané příležitosti:

- Nový rok, Valentýn, apríl a Den Země;
- Velikonoce včetně Velkého pátku a Velikonočního pondělí (datum se počítá);
- 1. a 8. květen, 5. a 6. červenec, 28. září, 28. říjen a 17. listopad;
- **Ručníkový den 25. května**;
- Halloween, Mikuláš, Vánoce a Silvestr.

Vánoční atmosféra pokračuje v kalendáři do 6. ledna, i když hlavní vánoční
svátky jsou 24.–26. prosince.

## Bezpečnost a ovládání

- Modul je volitelný a lze jej vypnout v nabídce **Správa volitelných modulů**.
- Při načtení pouze registruje položku menu; nic nevypisuje a nic nemění.
- Hlášky se zobrazují až po ručním výběru položky.
- Nepoužívá síť, telemetrii, externí služby ani další Python balíčky.
- Nemění konfiguraci, firewall, síťová rozhraní, služby ani systémový čas.
- Když datum neodpovídá svátku, zobrazí nejbližší příležitost.

Testy kalendáře jsou v tests/test_easter_eggs.py. Pro reprodukovatelné
ověření lze použít například:

    python3 lib/easter_eggs.py --date 2026-12-26
    python3 -m unittest tests.test_easter_eggs -v
