# Kompatibilita nftables JSON a vlastnický marker

## Zjištěný stav

Projekt získává aktuální stav přes `nft -j list ruleset`. Vlastnický inspector
v současnosti očekává přesný textový marker v poli `comment` objektu `table`.

To není bezpečné předpokládat pro Debian 12:

- Debian Bookworm publikuje balíček nftables `1.0.6-2+deb12u2`.
- Dokumentace `libnftables-json(5)` pro Bookworm popisuje objekt `table`
  pouze poli `family`, `name` a `handle`; pole `comment` v jeho výstupním
  schématu uvedeno není.
- Stejná dokumentace u objektu `rule` výslovně uvádí volitelné pole
  `comment`.
- Textová syntaxe nftables sice umožňuje komentář tabulky, ale samotná možnost
  komentář vytvořit nedokazuje, že jej konkrétní verze vrátí v JSON výstupu.

Zdroje:

- Debian Bookworm – balíček nftables:
  https://packages.debian.org/bookworm/nftables
- Debian Bookworm – JSON schema libnftables:
  https://manpages.debian.org/bookworm/libnftables1/libnftables-json.5.en.html
- Debian Bookworm – syntaxe tabulky:
  https://manpages.debian.org/bookworm/nftables/nftables.8.en.html

## Dopad na router-control

Aktuální implementace `lib/firewall_zones_ownership.py` čte
`table.comment`. Pokud jej daná verze ve výstupu JSON neposkytne, tabulka
bude vyhodnocena jako neoznačená a snapshot ji odmítne. To je bezpečné
fail-closed chování, ale znamená to, že vlastnictví a navazující obnova nejsou
pro tuto platformu funkčně ověřené.

Stejná kompatibilita musí být ověřena v celém řetězci:

- kontrola vlastnictví;
- tvorba a validace snapshotu;
- canonicalizer a restore allowlist;
- fingerprint a rollback planner;
- budoucí restore worker.

## Možné řešení – zatím bez změny implementace

Předběžně preferovaná varianta je přenést identifikační marker z objektu
`table` na komentář povinného baseline pravidla v neaktivním chainu.
JSON schema pravidla pole `comment` podporuje. Marker by musel být přesně
navázán na rodinu, tabulku, chain, pořadí a očekávaný výraz pravidla; pouhá
shoda textu komentáře nesmí sama o sobě autorizovat změnu.

Alternativou je zvýšit minimální požadovanou verzi nftables na verzi, u které
bude zahrnutí table comment do JSON výstupu doloženo a prakticky ověřeno.
To by mohlo vyloučit výchozí balíček Debianu 12.

Žádná z variant zatím není schválena ani implementována. Před změnou
vlastnického modelu je nutné rozhodnutí zadavatele a test proti skutečnému
výstupu `nft -j list ruleset` na podporované platformě.

## Další ověření

1. Získat skutečný JSON výstup pro přesně rendererem generované pravidla.
2. Ověřit, zda table comment v JSON výstupu skutečně chybí na nftables 1.0.6.
3. Ověřit, že komentář baseline pravidla je ve výstupu zachován.
4. Připravit integrační testy v disposable network namespace; testy nesmí
   zasahovat do hostitelského firewallu.
5. Dokud tyto body nejsou splněny, nepovolovat restore ani rollback worker.
