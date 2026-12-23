# router-control v0.5.28

Textové administrační rozhraní pro Debian/Linux router.

## Plán vývoje

Hlavní plán verzí a funkcí je veden v [docs/ROADMAP.md](docs/ROADMAP.md). Obsahuje aktuální stav, cíle etap 0.5.x až 1.0.0 i plán po 1.0. Budoucí funkce nejsou považovány za implementované, dokud nejsou dokončené a ověřené.

## Architektura

Projekt odděluje dvě vrstvy modulů:

- `modules/` – povinné základní moduly načítané pevně v `router-menu`.
- `modules/extra/` – volitelné doplňky načítané automaticky a abecedně.

Konfigurace `DISABLED_MODULES` v `config/router.conf` vypíná pouze doplňky.
Základní moduly tímto seznamem vypnout nelze.

## Řízení přístupu a broker (0.4.2–0.4.3)

Role admin, operator a monitor jsou odvozovány z vyhrazených systémových skupin.
Modul `lib/privileged_broker.py` obsahuje autorizační politiku podle UID a systémových skupin. Modul `lib/privileged_broker_server.py` přidává Unix-socket transport: UID klienta získává z kernelového `SO_PEERCRED`, nikoli z JSON požadavku.

Broker v této fázi dovoluje pouze read-only akce `metrics`, `status` a `diagnostics`. Status čte údaje z `/proc`, `/sys` a kapacitu kořenového filesystému; diagnostika čte IPv4 routovací a ARP tabulku. Neprovádí ping, DNS dotazy ani externí příkazy. Zálohování, obnova, správa sítě, uživatelů, Dockeru, VPN a notifikací zůstávají výslovně odmítnuty. Požadavek je omezen na 4096 bajtů a musí obsahovat pouze klíč `action`. Neplatný JSON, neznámé akce a chybějící oprávnění končí odmítnutím.

**Transport má oddělený handler jednoho klientského spojení a testy skutečného `socketpair` round-trip spojení včetně kernelového UID a odmítnutí chybného rámování. Broker je samostatná systemd služba s odděleným klientem; zatím není napojen do `router-menu` a před nasazením na cílový router vyžaduje ověření sandboxu na konkrétní verzi Debianu.** Spuštění modulu vyžaduje root. Socket má práva 0660 a vlastní jej root se skupinou `router-control-broker`; připojit se mohou pouze root a účty s přidělenou rolí router-control. Každá akce se navíc nezávisle autorizuje podle kernelově ověřeného UID a role. Správa rolí udržuje členství v transportní skupině souběžně s rolí; změna se projeví po novém přihlášení uživatele. Není zde shell, obecný command dispatch ani sudo pravidlo.

## Privilegovaný broker – transportní přístup (0.4.4)

Při přiřazení role admin, operator nebo monitor správa uživatelů přidá účet také do skupiny router-control-broker. Odebrání role odebere i toto členství. Broker socket je root:router-control-broker s režimem 0660; účty mimo tuto skupinu se k transportu nepřipojí. Samotné členství ve skupině nestačí k provedení akce: broker znovu ověřuje UID a RBAC oprávnění. Skupina se vytváří při správě rolí. Již existující role uživatelé musí být znovu přiřazeni ke své roli, aby získali transportní členství.

Broker zatím obsluhuje spojení sériově; systemd jednotka a klient jsou popsány v následující části. Přímé napojení do menu zatím chybí. Síťové/konfigurační operace nejsou dostupné. Tato verze stále není připravena jako plnohodnotná neprivilegovaná administrace.

## Broker jako systemd služba a klient (0.4.5)

Verze 0.4.5 přidává systemd jednotku `systemd/router-control-broker.service`
a omezeného klienta `lib/privileged_broker_client.py`. Služba běží jako root,
ale má omezené systémové schopnosti, přístup pouze k Unix socketům a zapisuje
jen do runtime adresáře. Socket zůstává `root:router-control-broker` s právy
`0660`. Klient před připojením ověřuje typ socketu, vlastníka, skupinu a práva.
Podporuje pouze read-only akce `metrics`, `status` a `diagnostics`.

### Ruční instalace brokeru na Debianu

Tato část je samostatný test privilegovaného brokeru; hlavní menu stále zůstává
root-only a broker zatím nepovoluje správu sítě ani jiné změnové akce.

Po rozbalení projektu do `/opt/router-control`:

```bash
sudo python3 /opt/router-control/lib/user_management.py assign "$USER" monitor --confirm
sudo install -m 0644 /opt/router-control/systemd/router-control-broker.service /etc/systemd/system/router-control-broker.service
sudo systemctl daemon-reload
sudo systemctl enable --now router-control-broker.service
```

Po přiřazení role se odhlaste a znovu přihlaste, aby se načetlo nové členství
ve skupinách. Poté spusťte jako běžný uživatel (bez sudo):

```bash
python3 /opt/router-control/lib/privileged_broker_client.py metrics
```

Služba vyžaduje existující skupinu `router-control-broker`, kterou vytvoří
správa uživatelů při prvním přiřazení role. Stav služby lze ověřit přes
`systemctl status router-control-broker` a její log přes
`journalctl -u router-control-broker -b`. Odstranění služby:
`sudo systemctl disable --now router-control-broker.service`.

Než se tato služba nasadí na router, je nutné ověřit její sandbox na konkrétní
verzi Debianu a chování při restartu. CI ověřuje syntaxi, testy a sestavení
archivu, nikoli běh systemd na FUTRO.

## Předletová kontrola hardwaru (0.4.7)

Před instalací nebo testováním na FUTRO lze bez root oprávnění spustit:

```bash
python3 /opt/router-control/lib/preflight.py
```

Kontrola pouze čte informace o systému, `/proc`, `/sys`, systemd, skupině brokeru, socketu a dostupných příkazech. Nic neinstaluje, nemění konfiguraci, nespouští služby a neupravuje síť. Výstup rozlišuje blokující nálezy (`FAIL`), upozornění (`WARN`) a informativní stav (`INFO`). Je určena jako první rychlá kontrola kompatibility před delším testovacím postupem.

Po úspěšném předletovém testu a po instalaci/přiřazení role lze ověřit skutečnou komunikaci se službou jedním příkazem:

```bash
bash /opt/router-control/scripts/hardware-smoke-test.sh
```

Tento smoke test pouze kontroluje stav služby a volá tři read-only broker akce (`metrics`, `status`, `diagnostics`). Nezapíná ani nerestartuje službu a nic nemění. Musí se spustit pod účtem, který má členství ve skupině `router-control-broker` a platné RBAC oprávnění.

## Zónový firewall – návrhový základ (0.5.1)

Nový modul `lib/firewall_zones.py` připravuje nezávislý datový model zón
(WAN, LAN, guest nebo další VLAN) a pravidel mezi nimi. Každá zóna má vlastní
rozhraní a IPv4 síť; volitelně také IPv6 prefix /64. Pravidlo určuje zdrojovou
a cílovou zónu, protokol, volitelné TCP/UDP porty a popis.

Generátor vytváří oddělenou tabulku `inet router_control_zones` s běžným
řetězcem `zone_forward`, který nemá vlastní hook ani základní chain policy.
Na konci řetězce je explicitní `drop`, takže při pozdějším bezpečném napojení
přes spravovaný dispatcher bude výchozí zákaz platit pouze pro provoz, který
do něj dispatcher skutečně předá. Samotná tabulka je nyní neaktivní a nemůže
ovlivnit běžící firewall. Nikdy se neprovádí `flush ruleset`.

Validace odmítá duplicitní názvy/rozhraní, překrývající se sítě, neplatné
prefixy, neznámé zóny, neplatné porty a nebezpečné znaky v popisech pravidel.

Příklad kontroly a zobrazení návrhu:

```bash
python3 lib/firewall_zones.py validate zones.json
python3 lib/firewall_zones.py render zones.json
```

Předběžnou kontrolu existujícího routeru lze spustit příkazem:

```bash
python3 lib/firewall_zones_preflight.py zones.json
```

Kontrola pouze čte seznam rozhraní přes `ip -j link show` a existující
nftables ruleset přes `nft -j list ruleset`. Ověří, že všechna zónová
rozhraní existují a že cílová tabulka již není obsazená. Vypíše také existující
forward base chainy k ruční revizi; sama neurčuje, zda jsou jejich pravidla
bezpečná nebo slučitelná. Při chybě příkazu či neplatném JSON skončí fail-closed.
Nic nezapisuje, neaplikuje ani nerestartuje.

**Tato etapa pouze validuje a vykresluje návrh.** Neinstaluje pravidla,
nemění aktivní firewall a zatím není napojená do menu. Před nasazením bude
nutné doplnit kontrolu kolizí s existujícím rulesetem, bezpečné napojení
neaktivního řetězce do spravovaného forward dispatcheru, ověření dostupnosti
správy routeru a automatický rollback. Samotné `nft -c` ověřuje syntaxi,
nikoli bezpečnost ani dopad pravidel.

## Kontrola nftables před aplikací (0.4.9)

Firewall menu nyní odděluje pouhou syntaktickou kontrolu od načtení pravidel.
Volba **Pouze ověřit konfiguraci nftables** spouští:

```bash
python3 /opt/router-control/lib/firewall_preflight.py /etc/nftables.conf
```

Nástroj používá pouze `nft -c -f`, odmítá chybějící, prázdný nebo symbolický
konfigurační soubor a má časový limit. Pravidla nenačítá a aktivní firewall
nemění. Samostatná volba pro načtení nejprve provede tuto kontrolu a následně
vyžaduje potvrzení s upozorněním na možné přerušení vzdáleného spojení.

**Důležité:** potvrzení ani syntaktická validace nejsou transakční rollback.
Před načtením pravidel je stále nutný lokální nebo alternativní přístup
k routeru. Automatická časově omezená obnova firewallu zatím implementována není.

## Požadavky

Debian 12 nebo kompatibilní Linux, Bash 4+, whiptail, tar, gzip, sha256sum,
find a Python 3. Další nástroje (nft, caddy, cscli, smartctl, sensors,
ethtool, wg, tailscale, dnsmasq, ppp) jsou potřeba jen pro odpovídající funkce.
Balíček ppp musí být nainstalovaný před uložením PPPoE údajů, protože poskytuje
standardní adresář /etc/ppp a soubory pro autentizaci.

```bash
sudo apt update
sudo apt install whiptail python3 tar gzip coreutils findutils
```

Pro PPPoE funkce navíc nainstalujte:
```bash
sudo apt install ppp
```

## Sestavení archivu

V kořenovém adresáři repozitáře:

```bash
chmod +x build-release.sh
./build-release.sh
```

Vznikne `dist/router-control-v0.5.2.tar.gz` a odpovídající SHA-256 soubor.
Jiný výstupní adresář lze zadat jako první argument. Skript ověří Bash syntaxi,
statické testy, Python unit testy IPv4/IPv6, obsah archivu a kontrolní součet.
Výchozí `SOURCE_DATE_EPOCH=0` zajišťuje reprodukovatelné časové značky.

## Instalace

Kontrola archivu a rozbalení:

```bash
cd dist
sha256sum -c router-control-v0.5.2.tar.gz.sha256
tar -xzf router-control-v0.5.2.tar.gz
```

Na cílovém routeru umístěte rozbalený adresář například do
`/opt/router-control` a spusťte `sudo /opt/router-control/router-menu`.
Projekt a konfigurace musí být chráněny před zápisem běžnými uživateli.
Před síťovými změnami mějte lokální nebo alternativní přístup k routeru.

## Prvotní konfigurace WAN/LAN (návrh)

V nabídce Správce sítě lze spustit průvodce, který zobrazí fyzické síťové karty a uloží výběr WAN a LAN portů do `/var/lib/router-control/network-plan.conf`. Soubor obsahuje názvy rozhraní i MAC adresy, aby bylo možné později ověřit, že se porty nezměnily.

Nabídka obsahuje také kontrolu uloženého návrhu: ověřuje, zda rozhraní stále existují a zda odpovídají uložené MAC adresy. Kontrolní rutina soubor nespouští jako shellový skript.

Průvodce zatím vytváří pouze návrh. **Nemění aktivní síť, názvy rozhraní, IP adresy, routování ani firewall.** Aplikace návrhu bude samostatná pozdější etapa s validací a možností rollbacku.

## Předběžná kontrola LAN bridge

Volba **Kontrola připravenosti LAN bridge (pouze čtení)** ověřuje fyzickou identitu vybraných LAN portů a jejich MAC adresy, existující nadřazené vazby, typ rozhraní a dostupnost rezervovaného jména `rc-lan0`. LAN port s přiřazenou IP adresou, administrativním stavem UP nebo aktivní routou je blokující chyba. Před budoucím připojením do bridge bude nutné bezpečně vyřešit jejich používání. Existující bridge ani rozhraní se nepřebírají. Kontrola je pouze diagnostická: bridge nevytváří, nemění IP adresy, routování, firewall ani síťové služby.

## DHCP a DNS

V nabídce DHCP / DNS lze zobrazit dnsmasq pronájmy a základní duplicity IP/MAC. Kontrola sousedů vypisuje neúspěšné ARP/NDP záznamy.

Nová volba **Pouze ověřit konfiguraci dnsmasq** spouští `dnsmasq --test --conf-file=...`. Kontroluje syntaxi zvoleného souboru a jeho zahrnutých konfigurací. Službu nerestartuje a nemění aktivní síť. Samotné ověření vyžaduje nainstalovaný příkaz `dnsmasq`.

## IPv4 a IPv6 – validační základ

`lib/ip_validation.py` obsahuje čisté validační funkce založené na standardní knihovně Pythonu:

- parsování IPv4/IPv6 adres s prefixem;
- parsování CIDR sítí a odmítnutí sítí s host bity;
- zjištění překryvu podsítí stejné adresní rodiny;
- kontrolu IPv4 brány vůči podsíti;
- kontrolu IPv6 brány v prefixu nebo link-local adresy.

Funkce jsou zatím pouze validační základ pro budoucí průvodce. **Nejsou ještě napojené na grafické menu a nevytvářejí ani neaplikují síťovou konfiguraci.** IPv6 forwarding, DHCPv6, Router Advertisements, DNS a IPv6 firewall zatím implementovány nejsou.

## Dual-stack konfigurační návrh (IPv4 / IPv6)

V nabídce Správce sítě je průvodce **připravit IPv4/IPv6 a DHCP návrh**.
Umožňuje vybrat WAN a LAN fyzické porty a zadat:

- WAN IPv4: DHCP, statická adresa/prefix a brána, PPPoE, nebo vypnuto;
- WAN IPv6: automatická konfigurace (SLAAC), DHCPv6, statická adresa/prefix a brána, nebo vypnuto;
- LAN IPv4 adresu routeru a DHCPv4 rozsah;
- LAN IPv6 prefix /64 a režim SLAAC, DHCPv6 nebo vypnuto.

Návrh ukládá názvy portů i jejich MAC adresy, aby bylo možné při pozdější aplikaci
ověřit identitu fyzických karet. Ukládá se do `/var/lib/router-control/ip-plan.json`
s právy 600 v adresáři s právy 700. Uložení je atomické. Při načtení se odmítá symlink
a soubor s příliš otevřenými právy. Validace kontroluje adresní rodiny,
brány, rozsahy DHCP, prefix /64, duplicity portů a překryv statických WAN/LAN
podsítí.

Více vybraných LAN portů je v této fázi pouze seznam budoucích členů LAN bridge.
**Bridge se nevytváří a porty se nespojují.** Návrh je pouze datový: neprovádí
změny rozhraní, IP adres, routování, DNS, DHCP služby, Router Advertisements,
DHCPv6 ani firewallu. Automatická WAN IPv6 konfigurace je zatím jen uložená
volba; implementace SLAAC/DHCPv6 klienta a serveru je další etapa.

Návrh lze zkontrolovat volbou **Zkontrolovat uložený IPv4/IPv6 návrh**.
Stejnou kontrolu lze spustit příkazem:

```bash
python3 lib/network_config.py validate /var/lib/router-control/ip-plan.json
```

## Nápověda při zadávání

Průvodce IP plánem před formulářem zobrazuje vysvětlení všech položek: WAN režim,
volitelná VLAN, statické adresy a brány, DHCP rozsah i IPv6 prefix. Popisuje také
rozdíl mezi fyzickým připojením (VDSL modem v bridge režimu nebo optický ONT
předávající Ethernet) a protokolem WAN (DHCP, statická IP nebo PPPoE).
Samotný formulář používá kratší popisky, aby se vešel na běžný terminál.

Formulář PPPoE uvádí, že se zadávají přihlašovací údaje od poskytovatele.
Heslo je standardně skryté; F2 jej dočasně zobrazí a dalším stiskem znovu skryje.
Přístupová nápověda je zobrazena přímo v terminálu.

## Stav PPPoE

Přehled PPPoE rozlišuje běžící proces pppd od skutečného stavu linky. Čte pouze novou část privátního logu vzniklou po spuštění spravované instance, z ní určí PPP rozhraní a ověří jeho příznak UP v sysfs. Za navázanou síťovou vrstvu označí stav až tehdy, když čerstvý log obsahuje vyjednání lokální IPv4 nebo IPv6 adresy. Pokud je log nejednoznačný, zkrácený nebo nelze stav ověřit, zobrazí neurčitý stav místo falešného potvrzení. Ani tento údaj nepotvrzuje dostupnost internetu.

## WAN PPPoE a VLAN – datový návrh

Datový model WAN nyní přijímá režim IPv4 `pppoe` a volitelné VLAN ID 1–4094.
VLAN ID může zůstat prázdné (`null`), protože ne každý poskytovatel VLAN vyžaduje.
Přihlašovací jméno ani heslo se do `ip-plan.json` neukládají. PPPoE návrh je
zatím pouze validační; nevytváří VLAN rozhraní, nespouští `pppd` a nemění síť.

V nabídce Správce sítě je volba **Nastavit PPPoE přihlašovací údaje**.
Je dostupná pouze tehdy, když uložený a ověřený IP plán používá PPPoE.
Formulář má skryté heslo jako výchozí stav; klávesa F2 jej dočasně zobrazí
a dalším stiskem znovu skryje. Heslo se zadává dvakrát pro kontrolu překlepu.

Heslo se ukládá do /etc/ppp/router-control/pppoe.secret s právy 600
v adresáři s právy 700. Standardní /etc/ppp/pap-secrets a
/etc/ppp/chap-secrets obsahují pouze uživatelské jméno a odkaz na tento
soubor, nikoli samotné heslo. Existující obsah těchto souborů mimo spravovaný
blok router-control se zachovává. Ukládání vyžaduje root a nainstalovaný balíček ppp. Údaje nejsou součástí
IP plánu, argumentů příkazové řádky ani výpisů aplikace. Při chybě zápisu se
aplikace pokusí obnovit původní PAP/CHAP soubory i heslo.

Po uložení přihlašovacích údajů lze volbou **Připravit PPPoE profil (bez připojení)**
vytvořit /etc/ppp/peers/router-control. Profil používá Debian plugin
rp-pppoe.so, uložené uživatelské jméno, MTU/MRU 1492 a případně IPv6CP.
Při zadaném VLAN ID odkazuje na připravené jméno rozhraní rc-wan-ID; samotné
VLAN rozhraní zatím nevytváří. Soubor je root-only a nepřepisuje cizí peer profil.

Příprava profilu pouze vytvoří soubor. **Nespouští pppd ani pon**, nemění
routování, DNS, síťové rozhraní nebo firewall. Samotné připojení je popsáno
v následující části.

### Kontrola připravenosti PPPoE

Nová volba **Zkontrolovat připravenost PPPoE (pouze čtení)** provede před budoucím
připojením kontrolu uloženého IP plánu, fyzického WAN portu a jeho MAC adresy,
stavu kabelového linku, případného VLAN ID a rodičovského portu, programu
`pppd`, pluginu `rp-pppoe.so`, PPPoE přihlašovacích údajů a peer profilu.
Kontrola nevypisuje uživatelské jméno ani heslo.

Výsledek rozlišuje úspěšné kontroly, upozornění a chyby. Nepřipojený kabel je
upozornění, nikoli důvod k odmítnutí ostatních kontrol. Pokud je zadána VLAN,
musí být již existující rozhraní `rc-wan-ID` ověřitelné proti očekávanému VLAN
ID a fyzickému WAN portu.

**Kontrola je pouze čtecí:** nespouští `pppd`, `pon`, `ip link`, nemění
rozhraní, routování, DNS ani firewall. Neprovádí automatickou opravu.

### Správa WAN VLAN

V nabídce Správce sítě je nyní samostatná položka **Správa WAN VLAN**.
Obsahuje zobrazení stavu (pouze čtení), vytvoření a odstranění WAN VLAN
rozhraní. Název rozhraní je stabilní `rc-wan-ID`, například `rc-wan-848`.

Před vytvořením se ověřuje fyzický WAN port a jeho MAC adresa podle uloženého
IP plánu. Existující rozhraní se nepřebírá, ani když má shodné VLAN ID.
Vytvoření vyžaduje potvrzení, ověření výsledného rodiče a VLAN ID a evidenci
vlastnictví v `/var/lib/router-control/managed-vlans.json` (root-only, práva
600). Při chybě po vytvoření se program pokusí VLAN odstranit, ale pouze pokud
stále odpovídá očekávanému rodiči a VLAN ID.

Odstranění je povoleno pouze pro VLAN, jejíž přesná identita odpovídá evidenci
router-control. Cizí, ručně vytvořená nebo pozměněná rozhraní se nemažou.
Vytvoření VLAN samo o sobě **nespouští PPPoE** a nevytváří trvalou konfiguraci
pro další start systému. Jde o běžící kernelové rozhraní; po restartu může
zaniknout. Před použitím na routeru je nutné ověřit správné VLAN ID u ISP.


### Řízení PPPoE spojení

Volba **Správa PPPoE spojení** poskytuje stav, připojení a odpojení PPPoE.
Připojení před spuštěním znovu provede kompletní read-only preflight. Spuštění
vyžaduje potvrzení v menu i přepínač `--confirm` při přímém volání CLI.

Router-control spouští `pppd nodetach call router-control` jako samostatný
proces. Jeho identitu eviduje v `/var/lib/router-control/pppoe/instance.json`
(PID, čas startu procesu z `/proc`, cesta k binárce a název peer profilu).
Adresář je root-only; stavový soubor má práva 600. Záznam neobsahuje PPPoE
uživatelské jméno ani heslo. Výpis stavu je pouze čtecí a nevytváří soubory. Aktuální kontrola potvrzuje identitu a běh spravovaného procesu `pppd`; sama o sobě nepotvrzuje úspěšně navázanou PPP linku ani dostupnost internetu. Rozlišení skutečného stavu PPP rozhraní bude samostatná navazující etapa.

Odpojení nejprve ověří PID, čas startu, spustitelný soubor a argumenty procesu.
Používá Linux `pidfd` a posílá pouze `SIGTERM` ověřené instanci. Pokud
identita nesouhlasí, systém nepodporuje pidfd nebo proces nereaguje, odpojení
se zablokuje; cizí procesy se nikdy neukončují a automatický `SIGKILL` se
nepoužívá. Neověřitelný stav se automaticky nepřebírá ani nemaže. Pokud evidovaný PID již v `/proc` vůbec neexistuje, lze použít samostatnou volbu **Vyčistit starou evidenci PPPoE**. Vyžaduje výslovné potvrzení a odstraní pouze soubor evidence; žádný proces neukončuje. Pokud PID existuje, ale identita nesouhlasí nebo ji nelze ověřit, cleanup je odmítnut.

**Důležité dopady na síť:** peer profil obsahuje `defaultroute` a
`usepeerdns`. Připojení proto může změnit výchozí trasu a DNS. Odpojení
nemusí obnovit předchozí trasu nebo DNS; automatický rollback těchto hodnot
zatím není implementován. Pokud IP plán používá VLAN, musí být její rozhraní
před připojením vytvořeno a ověřeno samostatnou správou WAN VLAN.

Není implementován systemd autostart. Po restartu se PPPoE automaticky
neobnoví. Provozní test připojení musí proběhnout na cílovém zařízení s lokálním
přístupem; samotné CI testy neověřují kompatibilitu konkrétního modemu, ONT
ani poskytovatele.

## Firewall zóny a směrování – základ 0.5.0

Přidán datový model firewall politiky WAN/LAN a generátor nftables návrhu.
Nástroj `lib/firewall_policy.py` ověřuje názvy rozhraní, LAN IPv4 síť,
volitelný IPv6 prefix /64 a konzistenci povolení LAN → WAN a IPv4 masquerading.
Politiku ukládá atomicky s právy 600.

Příklad vytvoření návrhu:

```bash
python3 lib/firewall_policy.py create /var/lib/router-control/firewall-policy.json \
  --wan-interface enp1s0 --lan-interface enp2s0 \
  --lan-ipv4-network 192.168.50.0/24 \
  --lan-ipv6-prefix fd42:1234:5678:50::/64
python3 lib/firewall_policy.py render /var/lib/router-control/firewall-policy.json
```

Generátor vytváří pouze oddělené nftables tabulky pro forward a IPv4 NAT.
Nesahá na INPUT/OUTPUT, neprovádí `flush ruleset`, nespouští `nft` a
neaplikuje žádná pravidla. Výstup je návrh k revizi, nikoli konfigurace
připravená k automatickému nasazení. Správa zón, pravidel mezi více LAN,
IPv6 NAT, transakční aplikace a rollback zůstávají dalšími kroky.

## Aktivní firewall

V nabídce Firewall a proxy lze zobrazit právě načtený nftables ruleset včetně handle identifikátorů (`nft -a list ruleset`). Počítadla paketů se zobrazí pouze u pravidel, která obsahují příkaz `counter`; tato funkce pravidla nemění.

## Vypnutí doplňků

V `config/router.conf` lze uvést například:

```bash
DISABLED_MODULES=("ssh" "sysctl")
```

Názvy odpovídají souborům v `modules/extra/` bez přípony `.sh`.\n\nPodrobný návod na vytvoření modulu, registraci položek menu, testování\na bezpečnostní pravidla je v [dokumentaci vývoje modulů](docs/DEVELOPING_MODULES.md).


## Licence

Zdrojový kód projektu router-control je poskytován pod licencí **GNU General Public License, verze 3 nebo (podle volby příjemce) jakákoli pozdější verze** — SPDX: `GPL-3.0-or-later`.

Úplné znění licence je v souboru `LICENSE`. Přehled rolí autorů a přispěvatelů je v `AUTHORS.md`. Přehled externích systémových nástrojů a licenčního oddělení je v `THIRD_PARTY_NOTICES.md`.

Projektové vedení, koncepce, požadavky a akceptační testování: **Jan Hošek**. Toto označení role není tvrzením, že zadavatel napsal každý řádek zdrojového kódu; konkrétní implementační příspěvky jsou dohledatelné v historii Git.

Router-control volá externí systémové programy jako samostatné procesy. Nejsou součástí projektu ani jeho release archivu. Jejich vlastní licence zůstávají nedotčeny; podrobnosti viz `THIRD_PARTY_NOTICES.md`.


### Zpřísněná kontrola připravenosti LAN bridge (0.3.21)

Předběžná kontrola nyní ověřuje také fyzickou identitu WAN portu a jeho MAC adresu. U LAN portů blokuje převod, pokud mají přiřazenou IP adresu, jsou administrativně UP, patří do jiné master vazby nebo přes ně vede aktivní route. Kontrola čte stav přes `ip -j` a sysfs; síť nemění.

Úspěšný výsledek znamená pouze to, že kontrolované porty jsou z pohledu této kontroly vhodnými kandidáty pro další přípravu. **Neznamená povolení k vytvoření bridge.** Aplikace bridge a přesun LAN IP zůstávají zablokované, dokud nebude hotová nezávislá časově omezená rollback pojistka a ověření, že se správce může k routeru vrátit. Vzdálená správa přes převáděný LAN port je zvlášť riziková.


## Správa uživatelů a oprávnění – základ 0.4.0

Přidán samostatný read-only modul `lib/access_control.py`, který sjednocuje
vyhodnocení rolí podle členství v systémových skupinách:

- `router-control-admin` – správce, plná sada oprávnění;
- `router-control-operator` – provozní obsluha, diagnostika a vytváření záloh;
- `router-control-monitor` – pouze čtení stavu, diagnostiky a metrik.

Účet root má vždy roli správce. Při více skupinách platí nejvyšší role.
Účet bez přiřazené skupiny nemá žádná oprávnění. Neznámá role nebo schopnost
se vyhodnotí jako zakázaná.

Aktuální oprávnění lze vypsat příkazem:

```bash
python3 lib/access_control.py
python3 lib/access_control.py --check read_metrics
```

Toto je společný základ pro budoucí terminálové a webové rozhraní, nikoli
hotová správa uživatelských účtů. Verze 0.4.0 zatím nevytváří systémové skupiny,
nemění členství uživatelů a nepovoluje přihlášení do hlavního menu bez root.
Před zpřístupněním funkcí neprivilegovaným účtům musí být jednotlivé akce
napojeny na kontrolu oprávnění; pouhé skrytí položky menu nestačí.

## Externí monitoring – Prometheus textfile exporter

`lib/monitoring_exporter.py` poskytuje read-only výstup v Prometheus text
formátu. Čte provozní dobu, RAM, využití kořenového filesystému a čítače
přenesených bajtů jednotlivých síťových rozhraní. Nepoužívá síťový listener,
neotevírá port a nemění konfiguraci routeru.

Příklad:

```bash
python3 lib/monitoring_exporter.py
```

Výstup lze předat Prometheus Node Exporteru přes jeho textfile collector,
nebo použít v Telegrafu či jiném monitorovacím systému, který umí číst
Prometheus text exposition. Exporter záměrně nevypisuje IP adresy, PPPoE
údaje, obsah konfigurace ani tajemství. Chybějící povinné systémové údaje
způsobí chybu místo falešných nulových hodnot.

## Další plánované provozní funkce

Následující oblasti jsou stále ve vývoji a nejsou součástí 0.4.0:

- doručování notifikací (nejprve lokální systémové události, následně e-mail/webhook);
- volitelná integrace Dockeru bez povinné závislosti na Docker Engine;
- úplná záloha systému a ověřený postup obnovy, oddělený od současných záloh konfigurací;
- vzdálená správa přes WireGuard VPN, včetně správy peerů a omezení oprávnění;
- plnohodnotná správa více uživatelů a rolí v UI.

Žádná z těchto funkcí se nesmí stát podmínkou běžného směrování paketů.


## Správa uživatelů a rolí – 0.4.1

Hlavní menu obsahuje položku **Správa uživatelů a rolí**. Správce může
vypsat běžné systémové účty a přiřadit jim jednu z rolí:

- `admin` – správce router-control;
- `operator` – provozní obsluha;
- `monitor` – pouze čtení a monitoring;
- odebrání role (`none)) – odstraní pouze členství ve spravovaných skupinách.

Správa je root-only. Mění pouze skupiny `router-control-admin`,
`router-control-operator` a `router-control-monitor`; ostatní členství
uživatele zachovává. Skupiny se vytvoří až při prvním použití. Každá změna
vyžaduje potvrzení a účet root nelze upravit. Při chybě se modul pokusí
obnovit původní členství ve spravovaných skupinách. Uživatel se musí po změně
znovu přihlásit.

**Bezpečnostní omezení této etapy:** hlavní `router-menu` zůstává root-only.
Přiřazení role samo o sobě uživateli nedává možnost spouštět privilegované
operace ani přihlašovat se do menu. Před podporou neprivilegované administrace
je nutné dokončit samostatný privilegovaný broker s úzkým seznamem povolených
akcí a ověřením oprávnění na straně brokeru; nesmí se použít obecné sudo pro
celý skript ani spouštění libovolného shell příkazu.


## Multi-zone firewall – read-only dry-run (0.5.2)

Nástroj `lib/firewall_zones_dry_run.py` připraví přehled zónové politiky bez
aplikace pravidel. Před sestavením reportu ověří existenci požadovaných
rozhraní a načte existující nftables ruleset pouze čtecími příkazy
`ip -j link show` a `nft -j list ruleset`.

Spuštění:

```bash
python3 lib/firewall_zones_dry_run.py /cesta/k/zones.json
python3 lib/firewall_zones_dry_run.py /cesta/k/zones.json --json
```

Report obsahuje vygenerovaný neaktivní chain, přehled povolených směrů a
výchozího zákazu mezi zónami, nalezené tabulky a base chainy (zejména
`forward` a `postrouting`), kolize názvů, varování a stav předletové kontroly.
Neznámý stav hostitele nebo chyba při čtení rulesetu znamená, že se report
neoznačí jako připravený k ruční revizi.

**Dry-run nemění firewall:** nespouští `nft -f`, `nft -c -f`, neprovádí
`flush ruleset`, nepřipojuje dispatcher a nevytváří zálohu. Proto nyní není
co rollbackem obnovovat. Přesný budoucí rozsah rollbacku zůstává záměrně
nedefinovaný, dokud nebude navržen a samostatně schválen konkrétní mechanismus
aplikace a dispatcher.

Vzdálená administrační cesta (například SSH) není zatím součástí zónové
politiky. Report proto výslovně uvádí, že její dostupnost nelze ověřit a že
před budoucí aplikací bude nutná explicitní ochrana management přístupu.
Výpis existujících chainů sám o sobě nedokazuje, zda je výsledná kombinace
pravidel bezpečná nebo zda zůstane router dostupný.



### Výslovné popsání administrační cesty (0.5.3)

Zónová politika může volitelně obsahovat objekt `management_access`:

```json
"management_access": {
  "interface": "enp2s0",
  "source_network": "192.168.50.10/32",
  "protocol": "tcp",
  "port": 22
}
```

Jde o popis přístupu ke správě routeru, nikoli o povolení firewallu. Validace
kontroluje rozhraní, zdrojovou IPv4/IPv6 síť, protokol a port. Read-only
předletová kontrola ověřuje také existenci administračního rozhraní.

Dry-run zobrazí zadané hodnoty, ale dosažitelnost spojení neoznačí jako
ověřenou a negeneruje pravidla pro INPUT. Správa routeru a forward provoz
zůstávají oddělené. Bez zadaného objektu zůstává administrační cesta
neznámá. Ani vyplněný objekt není důkazem, že se správce skutečně připojí;
před budoucí aplikací bude nutná samostatná ochrana a ověřovací mechanismus.
Tato verze stále nic neaplikuje, nemění nftables a neprovádí rollback.


## Bezpečnostní model transakční aplikace firewallu (specifikace 0.5.4)

Před implementací skutečné aplikace a rollbacku je definován samostatný
bezpečnostní kontrakt v [modelu transakce firewallu](docs/FIREWALL_TRANSACTION_MODEL.md).
Popisuje přesné vlastnictví spravované tabulky, opakovaný preflight,
root-only snapshot, nezávislý watchdog, potvrzení nové administrační relace,
omezený rollback a povinné negativní testy.

Jde zatím pouze o specifikaci. **Aplikace pravidel, watchdog ani rollback
nejsou implementovány.** Zvlášť důležité je, že samotný název tabulky
neprokazuje vlastnictví a že neznámé cizí forward chainy mají vést k odmítnutí
změny, nikoli k automatickému slučování pravidel.


## Kontrola vlastnictví zónové tabulky (0.5.6)

Modul `lib/firewall_zones_ownership.py` provádí pouze read-only klasifikaci
cílové tabulky `inet router_control_zones`. Samotný název tabulky nikdy
neprokazuje vlastnictví. Inspector rozlišuje neexistující tabulku, tabulku
bez markeru, cizí komentář, neznámou verzi markeru, chybný marker a přesný
podporovaný vlastnický marker.

Předpokládaný marker první verze je
`router-control;owner=router-control;schema=1`. Jeho přítomnost pouze
identifikuje tabulku jako vlastněnou podle tohoto schématu; **nepovoluje
aplikaci ani změnu firewallu**. Existující tabulka bez markeru nebo s
neznámým markerem se odmítne a nikdy se automaticky nepřevezme.
Předletová kontrola tuto klasifikaci používá a blokuje všechny existující
cílové tabulky, včetně správně označené vlastní tabulky, dokud nebude
samostatně dokončen a otestován transakční mechanismus.


Verze 0.5.6 navíc odmítá neúplné nebo chybně typované objekty `table`
ve výstupu nftables JSON. Testy pokrývají také realistickou strukturu
výstupu obsahující metainformace, jiné tabulky a chainy, aby se kontrola
vlastnictví neopírala o zjednodušený testovací formát.


Verze 0.5.7 rozšiřuje read-only preflight o přísnější kontrolu existujících
forward base chainů. Neúplné záznamy jsou odmítnuty a každý existující
forward base chain v současné fázi blokuje připravenost k budoucí aplikaci,
protože jeho souběh s plánovaným dispatcherem zatím není podporován.


## Bezpečné aktualizace projektu

Budoucí aktualizační mechanismus router-control má samostatný bezpečnostní kontrakt
v [modelu bezpečných aktualizací](docs/UPDATE_SECURITY_MODEL.md). Počítá s podepsaným
release manifestem, ověřením integrity, přípravou nové verze mimo aktivní instalaci,
zálohou a ověřeným návratem. **Aktualizátor zatím není implementován** a tento
projekt v současnosti nelze aktualizovat z menu. Aktualizace Debianu zůstane
oddělenou operací.
