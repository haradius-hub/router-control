# Externí nástroje a závislosti

Router-control volá samostatné systémové programy jako externí procesy. Nejsou součástí zdrojového kódu router-control, nejsou do něj linkovány a release archiv je neobsahuje jako přibalené binární soubory.

## Základní runtime nástroje

- Bash
- Python 3 (projektové Python moduly používají standardní knihovnu)
- whiptail
- tar, gzip
- sha256sum (coreutils)
- find (findutils)
- běžné nástroje Linuxu a util-linux podle konkrétních funkcí

## Volitelné systémové nástroje

Podle zapnutých funkcí mohou být volány například:

- iproute2: `ip`
- nftables: `nft`
- dnsmasq
- pppd a nástroje balíčku `ppp`
- ethtool
- smartmontools: `smartctl`
- lm-sensors: `sensors`
- WireGuard: `wg`
- Tailscale: `tailscale`
- Caddy
- CrowdSec: `cscli`

Konkrétní volitelné nástroje se instalují a aktualizují samostatně prostřednictvím distribuce nebo jejich poskytovatelů. Jejich licence se řídí jejich vlastními licenčními podmínkami. Pouhé spuštění samostatného externího programu přes příkazovou řádku samo o sobě neznamená, že se jeho licence stává licencí router-control.

## Distribuce a kontrola licencí

- Zdrojový kód router-control je licencován pod GNU GPL v3 nebo jakoukoli pozdější verzí (`GPL-3.0-or-later`).
- Release archiv obsahuje zdrojový kód projektu a licenční/dokumentační soubory, nikoli kopie výše uvedených systémových programů.
- Při distribuci celého obrazu systému nebo balíčku obsahujícího další programy je nutné samostatně splnit licenční a distribuční podmínky každého takového programu.
- Na Debianu jsou informace o licenci nainstalovaných balíčků obvykle dostupné v souborech `/usr/share/doc/<balíček>/copyright`.
- Tento seznam je orientační přehled integračních závislostí, nikoli úplný SBOM všech možných balíčků cílového systému. Před vytvořením distribučního obrazu routeru je nutné provést inventuru skutečně přibalených komponent.
