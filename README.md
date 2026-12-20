# router-control v0.3.3

Textové administrační rozhraní pro Debian/Linux router.

## Architektura

Projekt odděluje dvě vrstvy modulů:

- `modules/` – povinné základní moduly načítané pevně v `router-menu`.
- `modules/extra/` – volitelné doplňky načítané automaticky a abecedně.

Konfigurace `DISABLED_MODULES` v `config/router.conf` vypíná pouze doplňky.
Základní moduly tímto seznamem vypnout nelze.

## Požadavky

Debian 12 nebo kompatibilní Linux, Bash 4+, whiptail, tar, gzip, sha256sum,
find a Python 3. Další nástroje (nft, caddy, cscli, smartctl, sensors,
ethtool, wg, tailscale) jsou potřeba jen pro odpovídající funkce.

```bash
sudo apt update
sudo apt install whiptail python3 tar gzip coreutils findutils
```

## Sestavení archivu

V kořenovém adresáři repozitáře:

```bash
chmod +x build-release.sh
./build-release.sh
```

Vznikne `dist/router-control-v0.3.3.tar.gz` a odpovídající SHA-256 soubor.
Jiný výstupní adresář lze zadat jako první argument. Skript ověří Bash syntaxi,
statické testy, obsah archivu a kontrolní součet. Výchozí
`SOURCE_DATE_EPOCH=0` zajišťuje reprodukovatelné časové značky.

## Instalace

Kontrola archivu a rozbalení:

```bash
cd dist
sha256sum -c router-control-v0.3.3.tar.gz.sha256
tar -xzf router-control-v0.3.3.tar.gz
```

Na cílovém routeru umístěte rozbalený adresář například do
`/opt/router-control` a spusťte `sudo /opt/router-control/router-menu`.
Projekt a konfigurace musí být chráněny před zápisem běžnými uživateli.
Před síťovými změnami mějte lokální nebo alternativní přístup k routeru.

## Prvotní konfigurace WAN/LAN (návrh)

V nabídce Správce sítě lze spustit průvodce, který zobrazí fyzické síťové karty a uloží výběr WAN a LAN portů do `/var/lib/router-control/network-plan.conf`. Soubor obsahuje názvy rozhraní i MAC adresy, aby bylo možné později ověřit, že se porty nezměnily.

Nabídka obsahuje také kontrolu uloženého návrhu: ověřuje, zda rozhraní stále existují a zda odpovídají uložené MAC adresy. Kontrolní rutina soubor nespouští jako shellový skript.

Průvodce zatím vytváří pouze návrh. **Nemění aktivní síť, názvy rozhraní, IP adresy, routování ani firewall.** Aplikace návrhu bude samostatná pozdější etapa s validací a možností rollbacku.

## Aktivní firewall\n\nV nabídce Firewall a proxy lze zobrazit právě načtený nftables ruleset včetně handle identifikátorů (`nft -a list ruleset`). Počítadla paketů se zobrazí pouze u pravidel, která obsahují příkaz `counter`; tato funkce pravidla nemění.\n\n## Vypnutí doplňků

V `config/router.conf` lze uvést například:

```bash
DISABLED_MODULES=("ssh" "sysctl")
```

Názvy odpovídají souborům v `modules/extra/` bez přípony `.sh`.
