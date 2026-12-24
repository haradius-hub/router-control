# Kompatibilita nftables JSON a vlastnický marker

## Rozhodnutí

Byla schválena varianta A: vlastnický marker je umístěn na přesném prvním
baseline pravidle neaktivního chainu `inet router_control_zones/zone_forward`.
Komentář objektu `table` se pro identifikaci vlastnictví nepoužívá.

Marker:

```text
router-control;owner=router-control;schema=1
```

První pravidlo musí mít přesně tento výraz:

```text
ct state established,related accept comment "router-control;owner=router-control;schema=1"
```

## Důvod kompatibility

Debian Bookworm publikuje nftables 1.0.6. Jeho dokumentace JSON schématu
neuvádí pole `comment` u objektu `table`, zatímco objekt `rule` volitelné
pole `comment` výslovně podporuje. Samotná možnost vytvořit komentář
tabulky v textové syntaxi nedokazuje, že jej konkrétní verze vrátí v JSON.

Zdroje:

- Debian Bookworm – balíček nftables:
  https://packages.debian.org/bookworm/nftables
- Debian Bookworm – JSON schema libnftables:
  https://manpages.debian.org/bookworm/libnftables1/libnftables-json.5.en.html
- Debian Bookworm – syntaxe tabulky:
  https://manpages.debian.org/bookworm/nftables/nftables.8.en.html

## Přesná pravidla uznání vlastnictví

Read-only inspector uzná tabulku jako vlastněnou pouze tehdy, když:

1. existuje právě jedna tabulka s rodinou `inet` a názvem
   `router_control_zones`;
2. existuje právě jeden chain `zone_forward` v této tabulce;
3. chain je regular chain bez hooku, typu base chain, policy nebo device binding;
4. první pravidlo chainu má přesnou rodinu, tabulku a název chainu;
5. první pravidlo obsahuje přesný conntrack výraz
   `established,related` následovaný verdictem `accept`;
6. první pravidlo obsahuje přesný marker v poli `rule.comment`;
7. marker se v cílové tabulce nevyskytuje na žádném dalším pravidle.

Komentář tabulky není důkazem vlastnictví. Samotný marker na jiném pravidle,
ve špatném pořadí nebo s jiným výrazem nestačí. Neznámá či nejednoznačná
struktura se odmítá (fail-closed).

## Stav implementace

- Renderer vkládá marker na první baseline pravidlo.
- Ownership inspector ověřuje přesnou identitu tabulky, chainu, pořadí,
  výrazu a komentáře.
- Snapshot a fingerprint používají stejný ownership inspector.
- Restore allowlist očekává marker na prvním baseline pravidle a nevyžaduje
  `table.comment`.
- Test fixtures byly převedeny na nový formát.
- Integrační test na Debian Bookworm/nftables 1.0.6 nyní v CI úspěšně
  ověřuje přesný baseline marker, conntrack JSON, TCP destination-port set,
  ICMP/ICMPv6 a read-only snapshot/canonicalizer round-trip v izolovaném
  network namespace.
- Žádný firewall apply ani rollback worker tímto rozhodnutím nevzniká ani
  není povolen.

## Tvar JSON výrazů na nftables 1.0.6

První skutečný výstup z Debian Bookworm CI ukázal dva odlišné tvary JSON:
conntrack výraz používá operátor `in`: více stavů je přímé JSON pole
`\"right\": [\"established\", \"related\"]`, jediný stav je skalární řetězec
`\"right\": \"invalid\"`; TCP/UDP množina portů používá operátor `==` a objekt
`\"right\": {\"set\": [80, 443]}`. Tyto tvary nejsou
zaměnitelné. Výstup `meta l4proto` navíc vrací číselné IANA protokolové ID
(1 pro ICMP a 58 pro ICMPv6), nikoli textový název. Renderer používá syntaxi
`icmpv6`; restore allowlist proto přijímá pouze číselné hodnoty 1 a 58.
Číselné hodnoty TCP/UDP (6 a 17) se nepovolují, protože renderer je pro tyto
protokoly zapisuje textově a není důvod rozšiřovat restore allowlist nad
skutečně generované JSON výrazy. Testy ověřují odmítnutí nepodporovaných ID.

## Zbývající ověření

1. Rozšířit integrační test na všechny skutečně generované expression tvary
   (zejména ICMP/ICMPv6 a další podporované portové varianty) a ověřit
   canonicalizer round-trip proti reálnému JSON.
2. Teprve po těchto kontrolách pokračovat k atomickému restore batch.
   Restore worker a watchdog zůstávají blokované, dokud neprojdou všechny
   samostatné bezpečnostní brány.
