#!/usr/bin/env python3
"""Offline calendar of harmless router-control holiday Easter eggs."""
from __future__ import annotations
import argparse
from datetime import date, timedelta

def easter_sunday(year: int) -> date:
    """Gregorian Easter Sunday (Meeus/Jones/Butcher)."""
    a = year % 19
    b, c = divmod(year, 100)
    d, e = divmod(b, 4)
    f = (b + 8) // 25
    g = (b - f + 1) // 3
    h = (19 * a + b - d - g + 15) % 30
    i, k = divmod(c, 4)
    l = (32 + 2 * e + 2 * i - h - k) % 7
    m = (a + 11 * h + 22 * l) // 451
    month = (h + l - 7 * m + 114) // 31
    day = ((h + l - 7 * m + 114) % 31) + 1
    return date(year, month, day)

def observances(year: int) -> dict[date, tuple[str, str]]:
    fixed = {
        (1, 1): ("Nový rok", "Ať nový rok přinese stabilní linky a minimum výpadků."),
        (2, 14): ("Valentýn", "I síťové pakety si zaslouží trochu lásky. ❤️"),
        (4, 1): ("Apríl", "Dnešní hlášení: router právě dostal křídla. Apríl!"),
        (4, 22): ("Den Země", "Šetři energii, recykluj hardware a nech pakety proudit rozumně."),
        (5, 1): ("Svátek práce", "Dnes může odpočívat správce. Router pracuje dál."),
        (5, 8): ("Den vítězství", "Připomínáme si Den vítězství."),
        (5, 25): ("Ručníkový den", "DON'T PANIC! Nezapomeň na svůj ručník. Je to ta nejdůležitější výbava stopaře. 🧣"),
        (7, 5): ("Den slovanských věrozvěstů Cyrila a Metoděje", "Dnes slavíme příchod Cyrila a Metoděje."),
        (7, 6): ("Den upálení mistra Jana Husa", "Připomínáme si Jana Husa a jeho odkaz."),
        (9, 28): ("Den české státnosti", "Dnes je Den české státnosti."),
        (10, 28): ("Den vzniku samostatného československého státu", "Připomínáme si vznik Československa."),
        (10, 31): ("Halloween", "Pozor na duchy v síti. Ne každý neznámý paket je přátelský. 👻"),
        (11, 17): ("Den boje za svobodu a demokracii", "Připomínáme si 17. listopad."),
        (12, 5): ("Mikuláš", "Router byl letos hodný. Firewall si ale raději zkontroluje seznam. 😈"),
        (12, 24): ("Štědrý den", "Přejeme klidné Vánoce, minimum logů a žádné noční incidenty. 🎄"),
        (12, 25): ("1. svátek vánoční", "Veselé Vánoce! Ať vám pod stromečkem přistane rychlá konektivita. 🎄"),
        (12, 26): ("2. svátek vánoční – sv. Štěpán", "Krásný druhý svátek vánoční! Ať router drží linku a vy máte klid. 🎄"),
        (12, 31): ("Silvestr", "Šťastný nový rok! A prosím, žádné experimenty s firewallem po půlnoci. 🥳"),
    }
    result = {date(year, month, day): value for (month, day), value in fixed.items()}
    easter = easter_sunday(year)
    result[easter - timedelta(days=2)] = ("Velký pátek", "Přejeme klidný Velký pátek.")
    result[easter] = ("Velikonoční neděle", "Veselé Velikonoce! Ať se vám podaří najít všechna vajíčka. 🐣")
    result[easter + timedelta(days=1)] = ("Velikonoční pondělí", "Koledníkům výslužku, routeru stabilní napájení. 🐰")
    return result

def render_message(today: date) -> str:
    calendar = observances(today.year)
    current = calendar.get(today)
    lines = [f"Kalendář Easter Eggů – {today.strftime('%d. %m. %Y')}", ""]
    if current:
        name, message = current
        lines.extend([f"🎉 Dnes: {name}", "", message])
    elif (today.month == 12 and today.day >= 27) or (today.month == 1 and today.day <= 6):
        lines.extend(["🎄 Vánoční období ještě pokračuje!", "", "Dopřej si klid, cukroví a stabilní síť. DON'T PANIC!"])
    else:
        lines.extend(["Dnes není v kalendáři zvláštní svátek.", ""])
    upcoming = sorted((day, value) for day, value in calendar.items()
                      if today < day <= today + timedelta(days=30))
    if upcoming:
        day, (name, _) = upcoming[0]
        lines.extend(["", f"Nejbližší další příležitost: {day.strftime('%d. %m.')} – {name}."])
    lines.extend(["", "Easter Eggy jsou pouze kosmetické. Nemění síť, firewall, konfiguraci ani služby.",
                  "Kalendář pracuje offline a nic neodesílá."])
    return "\n".join(lines)

def main() -> int:
    parser = argparse.ArgumentParser(description="Offline kalendář svátků router-control.")
    parser.add_argument("--date", help="Testovací datum ve formátu YYYY-MM-DD.")
    args = parser.parse_args()
    try:
        selected = date.fromisoformat(args.date) if args.date else date.today()
    except ValueError:
        parser.error("--date musí být platné datum ve formátu YYYY-MM-DD.")
    print(render_message(selected))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
