# Izolace firewall rollback workeru – návrh a bezpečnostní brány

**Stav k 1. 1. 2027: check-only worker je spuštěn přes otestovaný procesní supervisor a napojen na výchozí IPC handler. Systemd služba ani mutující rollback worker nejsou implementovány.**
Tento dokument neurčuje povolení firewall apply a není souhlasem s nasazením.

Konkrétní rozhodnutí pro první root-only check-only IPC endpoint (UID/GID, socket path a mode, systemd socket activation, omezení služby a implementační brány) je odděleně popsáno v [FIREWALL_ROLLBACK_IPC_SERVICE_CONTRACT.md](FIREWALL_ROLLBACK_IPC_SERVICE_CONTRACT.md). Jde o návrhový kontrakt; server ani systemd unit zatím nejsou implementovány.


## 1. Rozhodnutí o hranici procesu

`run_firewall_rollback_worker_check()` zůstává pouze check-only obalem bez mutačních oprávnění. Produkční výchozí IPC cesta jej nyní spouští přes `run_isolated_firewall_rollback_worker_check()` v samostatném procesu `spawn`. Jde o procesní oddělení a časové/velikostní limity, nikoli o systemd sandbox nebo mutující rollback worker.

Budoucí worker musí mít samostatný životní cyklus procesu. Volající část
router-control nesmí předávat shellový příkaz, cestu k libovolnému souboru,
nftables syntaxi ani libovolný restore batch. Předává pouze omezený identifikátor
transakce a očekávaný režim operace. Worker si veškeré důkazy načítá z
předem nakonfigurovaných, důvěryhodných umístění a sám je znovu validuje.

Protokol musí být verzovaný, omezený velikostí a jednoznačný. Vstup i výstup
musí odmítat duplicitní JSON klíče, neznámá povinná pole, neplatné typy,
nadlimitní data a nekanonická UUID. Chybový výsledek nesmí obsahovat citlivý
obsah journalu, snapshotu ani tajemství.

### Check-only IPC a procesní hranice – implementováno, bez systemd služby

`lib/firewall_rollback_ipc.py` obsahuje striktní požadavek/odpověď, 4096B length-prefixed rámování, streamové I/O s částečným čtením/zápisem, konečný socket timeout, kernelové `SO_PEERCRED` ověření UID/GID, handler jednoho spojení a sekvenční listener loop. Listener přebírá již otevřený AF_UNIX stream socket; systemd socket activation a unit zatím nejsou dodány ani povoleny.

Výchozí handler nyní volá pevný supervisor v `lib/firewall_rollback_supervisor.py`. Ten používá multiprocessing `spawn`, nikoli shell nebo uživatelem volitelný příkaz. Do potomka předává pouze důvěryhodné lokální cesty, kanonické UUID transakce a očekávané UID. Callback lze dodat pouze explicitně jako testovací seam; IPC data jej nikdy nevybírají.

Procesní hranice má samostatný timeout (výchozí 35 s, pevný strop 60 s), maximální odpověď 1 KiB, přesné schéma odpovědi a ukončení potomka při timeoutu nebo poruše. Potomek vrací pouze `verified` nebo `failed_locked`; nevypisuje diagnostiku, journal, snapshot ani restore batch. IPC odešle úspěšnou odpověď pouze po ověření kompletního reportu. Selhání, neúplná odpověď, nadlimitní data, pád nebo neúspěšný stav končí fail-closed.

Timeout IPC socketu omezuje síťové čtení/zápis; timeout worker procesu je samostatný limit. Pokud supervisor zůstane živý, po potvrzeném ukončení a reapnutí potomka pod transakčním zámkem uzavře případný `CHECK_STARTED` jako `FAILED_LOCKED`. Nikdy neopakuje kontrolu a nemění již terminální záznam. Progress schema 2 persists the worker PID, Linux procfs starttime (stat field 22), and kernel boot ID. On a later supervisor invocation, a matching live process is left untouched; a missing PID, reused PID with a different starttime, or different boot ID permits only CHECK_STARTED → FAILED_LOCKED. Unreadable or malformed procfs evidence fails closed and leaves the record locked. Recovery never retries the check or mutates nftables. Samotná procesní izolace není bezpečnostní sandbox a nedokládá omezení capabilities, filesystemu nebo syscallů.

Dekodér neposkytuje přístup k souborům, nftables ani oprávnění k mutaci.

## 2. Rozdělení oprávnění

### Check-only fáze

- Samostatná identita procesu; žádný obecný root shell.
- Žádné `CAP_NET_ADMIN`, pokud konkrétní ověřený read-only postup pro daný
  host prokáže, že není potřeba. Pokud jej čtení nftables vyžaduje, oprávnění
  musí být posouzeno samostatně a omezeno na tento proces.
- Žádný zápis do systémové konfigurace, síťových souborů ani modulů.
- Přístup pouze ke konkrétním adresářům journalu, snapshotu a progress store.
- Výstup pouze omezený report; žádný restore batch ani příkaz pro volajícího.

### Budoucí mutační fáze – zatím zakázaná

- Pokud bude skutečně nutná změna nftables, oprávnění `CAP_NET_ADMIN`
  smí mít pouze úzce vymezený broker/worker, nikoli webové GUI, menu ani
  obecný aplikační proces.
- Oprávnění musí být aktivní pouze pro přesně vymezenou operaci a nesmí
  umožnit obecný shell, libovolný příkaz ani změnu cizích tabulek.
- Žádná cesta nesmí přijímat batch z UI, API nebo doplňku.
- Před mutací se musí pod stejným transakčním zámkem znovu ověřit journal,
  snapshot, boot/deadline evidence, ownership marker a živý fingerprint.
- Po mutaci je povinné nezávislé načtení rulesetu a ověření přesné shody.
  Nulový exit code nftables sám o sobě není důkaz úspěšného rollbacku.

## 3. Požadované systemd omezení

Konkrétní unit lze vytvořit až po uzavření IPC protokolu, identity a
přístupových práv. Její výchozí stav musí být disabled a nesmí být aktivována
instalací ani aktualizací.

Před povolením musí laboratorní testy prokázat účinnost relevantních voleb:

- `NoNewPrivileges=yes`
- `ProtectSystem=strict`
- `ProtectHome=yes`
- `PrivateTmp=yes`
- `PrivateDevices=yes`, pokud neblokuje nutné rozhraní
- `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`,
  `ProtectControlGroups=yes`
- `RestrictSUIDSGID=yes`, `LockPersonality=yes`
- `RestrictAddressFamilies=` pouze s nezbytnými rodinami
- `SystemCallFilter=` po ověření na podporované verzi Debianu
- `CapabilityBoundingSet=` a `AmbientCapabilities=` prázdné pro
  check-only profil; budoucí mutační profil se posuzuje odděleně
- explicitní `ReadOnlyPaths=` a minimální `ReadWritePaths=`

Nesmí se bez testu předpokládat, že kombinace hardening voleb funguje:
nefunkční sandbox znamená odmítnutí spuštění, nikoli fallback na méně
omezený režim. Unit nesmí mít `ExecStart` s interpretem shellu ani
sestavovat příkaz z uživatelských dat.

## 4. Zámky, souběh a crash recovery

- Kernelový transakční zámek zůstává jediným serializačním bodem pro
  watchdog, potvrzení, checker a budoucí worker.
- Zámek se získává neblokujícím způsobem; obsazení znamená bezpečné odmítnutí
  nebo omezené opakování, nikoli paralelní pokračování.
- Progress záznam je svázán s transaction ID i attempt ID. Nový pokus nesmí
  přepsat nedokončený pokus bez explicitního, testovaného recovery pravidla.
- Stav `CHECK_STARTED` není důkazem provedené mutace ani automatickým
  oprávněním pokračovat. Současný progress store neobsahuje APPLY/ROLLBACK
  fáze a nesmí být rozšířen o ně bez samostatného kontraktu.
- Po pádu se worker nejprve znovu připojí k journalu a živému stavu.
  Pokud nelze jednoznačně určit dokončený krok, přejde do
  `FAILED_LOCKED` a vyžádá zásah správce.
- Žádný automatický retry nesmí opakovat nftables mutaci jen na základě
  posledního progress záznamu.

## 5. Povinné akceptační testy před systemd integrací

1. Proces běží pod očekávanou identitou a nemůže získat další oprávnění.
2. Check-only proces nedokáže měnit nftables ani systémové soubory.
3. Přístup mimo explicitní adresáře je odmítnut; symlinky a hardlinky jsou
   odmítnuty.
4. Vstupní IPC odmítá neplatné, duplicitní, nadlimitní a neznámé požadavky.
5. Souběžné spuštění, watchdog a administrátorské potvrzení jsou serializovány.
6. Check-only recovery po restartu supervisoru je implementováno: ověřuje PID, procfs starttime a boot ID; chybějící proces, PID reuse nebo změna bootu uzavře `CHECK_STARTED` jako `FAILED_LOCKED`, zatímco odpovídající živý proces zůstane nedotčen. Nečitelný důkaz fail-closed ponechá záznam uzamčený. Mutující operace a její crash recovery nejsou implementovány.
7. Testy ověřují přesný auditní záznam bez úniku tajemství.
8. Test v disposable network namespace prokáže nulovou změnu hostitelského
   rulesetu a zákaz zásahu do cizí tabulky.
9. Debian Bookworm a další podporované systemd/nftables kombinace jsou
   kvalifikovány samostatně.
10. Správce má explicitní možnost operaci odmítnout; žádná automatická
    aktivace služby ani firewall apply.

## 6. Rozhodovací brány

1. Schválit procesní a IPC kontrakt.
2. Implementovat pouze neprivilegovaný check-only proces a testy identity.
3. Ověřit systemd sandbox v izolovaném prostředí.
4. Check-only crash recovery po restartu supervisoru je implementováno a pokryto testy; zbývá ověřit jej v systemd provozním modelu a kvalifikovat sandbox.
5. Teprve poté samostatně navrhnout privilegovaný broker a mutační kontrakt.
6. Po nezávislém bezpečnostním review a laboratorních testech zvážit
   povolení firewall apply.

**Do uzavření všech bran zůstává `application_allowed=false`,
`rollback_allowed=false`, `watchdog_armed=false`.**


### Kernelová identita IPC protistrany – validační stavební blok

`read_unix_peer_credentials()` čte kernelové `SO_PEERCRED` z již přijatého
Unix-domain socketu a vrací PID/UID/GID. `authorize_unix_peer()` porovnává
credential s explicitně předaným lokálním očekávaným UID a volitelným GID;
žádné výchozí UID ani automatická volba účtu nejsou zabudované. Testy pokrývají
shodu, neshodu, neplatná data a ověření volání `getsockopt`.

Toto samo o sobě nevytváří ani neinstaluje produkční socket. Knihovní
handler jednoho spojení, sekvenční listener loop, streamové timeouty a
validace existujícího socketu jsou již implementovány. Stále chybí pevné
produkční propojení se systemd socket activation, instalovaná služba a
kvalifikace sandboxu. První kontrakt zůstává root-only; přechod na oddělený
service account vyžaduje samostatný návrh vlastnictví progress/journal/snapshot
úložišť. Žádné UID není odhadnuto ani automaticky schváleno.
