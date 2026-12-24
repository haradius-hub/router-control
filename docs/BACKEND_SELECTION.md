# Výběr systémových backendů

## Účel

router-control je jednotné administrační centrum pro linuxový router. Není
cílem prosadit jednu konkrétní implementaci síťové služby. Pokud Linux nabízí
více rozumných nástrojů pro stejnou oblast, projekt má podporovat více
backendů a umožnit správci zvolit si ten, který mu vyhovuje.

Příklady oblastí s více možnými backendy:

| Oblast | Příklady backendů |
|---|---|
| Správa síťových rozhraní | systemd-networkd, ifupdown |
| Firewall | nftables; další backend pouze po samostatném bezpečnostním návrhu |
| DHCP/DNS | dnsmasq, Kea, samostatný DNS resolver |
| VPN | WireGuard, OpenVPN |
| Ochrana přihlášení | fail2ban, volitelně CrowdSec |
| Monitoring | systémové nástroje, Prometheus exporters a další adaptéry |

Seznam je orientační, nikoli tvrzení, že jsou všechny backendy již
implementované nebo plně podporované.

## Zásady výběru

1. **Volba správce:** pokud existuje více podporovaných backendů, správce si
   může vybrat. Výchozí volba nesmí být zaměněna za jedinou podporovanou možnost.
2. **Detekce bez změn:** při prvním spuštění se zjišťuje, jaké nástroje a
   služby jsou nainstalované, jaké verze běží a které konfigurace již existují.
   Detekce je read-only.
3. **Respektování existujícího systému:** nalezená konfigurace se nepřepisuje
   ani nemigruje automaticky. Při zjištění více konkurenčních správců stejné
   oblasti se zobrazí konflikt a doporučený bezpečný postup.
4. **Explicitní instalace:** chybějící backend lze nabídnout k instalaci přes
   systémový balíčkovací mechanismus. Instalace vyžaduje samostatné potvrzení,
   přehled balíčků a kontrolu dostupnosti repozitářů. Žádné tiché instalace.
5. **Schopnosti, ne jen název:** každý backend deklaruje podporované funkce,
   limity, požadované verze, závislosti a bezpečnostní vlastnosti. GUI nesmí
   nabídnout funkci, kterou vybraný backend neumí bezpečně realizovat.
6. **Oddělené adaptéry:** společné rozhraní popisuje požadovaný výsledek
   (např. DHCP scope nebo VPN peer); konkrétní adaptér jej překládá do nativní
   konfigurace a příkazů zvoleného programu. Nativní nástroje zůstávají
   autoritou pro vlastní běh služby.
7. **Jedna autorizační cesta:** všechny adaptéry používají společnou validaci,
   RBAC, privileged broker, audit a transakční/rollback mechanismy. Modul
   nesmí obcházet bezpečnostní vrstvu přímým voláním privilegovaných příkazů.
8. **Bezpečná změna backendu:** přechod z jednoho backendu na druhý je
   samostatná migrační operace s inventurou, zálohou, kontrolou konfliktů,
   plánem návratu a výslovným souhlasem správce. Není to pouhé přepnutí
   konfigurační položky.
9. **Žádný vendor lock-in:** konfigurace a stav se ukládají v dokumentovaném
   společném modelu, kde je to rozumné. Nativní konfigurace zůstává čitelná a
   spravovatelná standardními linuxovými nástroji.

## Konfigurace

Výběr backendu bude uložen explicitně po jednotlivých oblastech, nikoli jako
jediná globální volba pro celý router. Koncepční příklad (nejde o aktuálně
implementovaný formát):

```ini
[network]
backend = systemd-networkd

[firewall]
backend = nftables

[dhcp_dns]
backend = dnsmasq

[vpn]
backend = wireguard
```

Hodnota `auto` může být nabízena pouze jako detekční režim při prvotním
zjišťování. Pokud detekce najde více možných správců nebo nejednoznačný stav,
musí vyžádat rozhodnutí správce; nesmí náhodně vybrat jeden nástroj.

## Stav implementace

Tento dokument stanovuje cílovou architekturu. Aktuální implementace již
obsahuje některé kontroly dostupnosti nástrojů a konfigurací, ale jednotný
registry/backend adapter framework, deklarace schopností a uživatelská volba
pro všechny oblasti ještě nejsou dokončené. Neoznačovat je proto za hotové.

Postup implementace:

1. inventura existujících kontrol a přímých volání nástrojů;
2. definice společného kontraktu backendu a capability modelu;
3. první read-only registry a detekce bez změn systému;
4. adaptéry pro již podporované nástroje, bez změny jejich nativních
   konfiguračních formátů;
5. výběr backendu v konfiguraci a terminálovém menu;
6. teprve poté rozšíření výběru do webového GUI;
7. další backendy přidávat po jednom, s testy kompatibility a bezpečnosti.

První implementační krok nesmí měnit aktivní síť, firewall ani služby.
