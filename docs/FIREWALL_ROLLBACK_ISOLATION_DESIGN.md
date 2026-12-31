# Izolace firewall rollback workeru – návrh a bezpečnostní brány

**Stav: návrhový kontrakt. Není implementována systemd služba ani mutující worker.**
Tento dokument neurčuje povolení firewall apply a není souhlasem s nasazením.

Konkrétní rozhodnutí pro první root-only check-only IPC endpoint (UID/GID, socket path a mode, systemd socket activation, omezení služby a implementační brány) je odděleně popsáno v [FIREWALL_ROLLBACK_IPC_SERVICE_CONTRACT.md](FIREWALL_ROLLBACK_IPC_SERVICE_CONTRACT.md). Jde o návrhový kontrakt; server ani systemd unit zatím nejsou implementovány.


## 1. Rozhodnutí o hranici procesu

Současný `run_firewall_rollback_worker_check()` je pouze knihovní check-only obal.
Není to samostatný proces, systemd služba ani rollback worker. Nesmí být
prezentován jako izolovaný nebo připravený k mutaci.

Budoucí worker musí mít samostatný životní cyklus procesu. Volající část
router-control nesmí předávat shellový příkaz, cestu k libovolnému souboru,
nftables syntaxi ani libovolný restore batch. Předává pouze omezený identifikátor
transakce a očekávaný režim operace. Worker si veškeré důkazy načítá z
předem nakonfigurovaných, důvěryhodných umístění a sám je znovu validuje.

Protokol musí být verzovaný, omezený velikostí a jednoznačný. Vstup i výstup
musí odmítat duplicitní JSON klíče, neznámá povinná pole, neplatné typy,
nadlimitní data a nekanonická UUID. Chybový výsledek nesmí obsahovat citlivý
obsah journalu, snapshotu ani tajemství.

### První IPC kontrakt – implementováno, zatím bez serveru

`lib/firewall_rollback_ipc.py` nyní poskytuje čistý dekodér požadavku
`decode_check_request()`. Přijímá nejvýše 4096 bajtů UTF-8 JSON a přesně
tři pole: `schema: 1`, `operation: "check_only"` a kanonické UUID
`transaction_id`. Odmítá duplicitní klíče, neznámá/chybějící pole,
neplatné UTF-8/JSON, nepodporované verze a operace, nekanonická UUID
a nadlimitní vstupy. Testy jsou v `tests/test_firewall_rollback_ipc.py`.

Toto je pouze validační stavební blok: zatím neexistuje socket/server,
ověření identity protistrany ani samostatný proces. Modul navíc definuje
minimální odpovědní obálku `encode_check_response()` /
`decode_check_response()`: pouze kanonické ID transakce a stav
`verified` nebo `failed_locked`. Odpověď nepřenáší diagnostiku, cesty,
obsah journalu ani citlivé údaje. Transportní rámování a autentizace protistrany
zůstávají neimplementované.
Pro transportní rámování jsou doplněny čisté funkce `encode_ipc_frame()` a
`decode_ipc_frame()`: čtyřbajtová big-endian délka, neprázdné tělo a limit
4096 bajtů. Dekodér odmítá zkrácené rámce, nadbytečné bajty a neplatné délky.
Rámování samo nečte ze socketu, neřeší částečné síťové čtení, timeouty,
peer credentials ani autorizaci. Tyto funkce proto stále nejsou IPC serverem.

Pro bezpečné streamové I/O jsou nyní doplněny také `receive_ipc_frame()` a `send_ipc_frame()`: čtení opakuje `recv()` až do získání celé hlavičky a těla, zápis opakuje `send()` až do odeslání celého rámce. Předčasné EOF, nulový zápis, socketová chyba/timeout a neplatná délka končí fail-closed chybou. Funkce samy nenastavují timeout; jejich budoucí volající jej musí nastavit na konečnou hodnotu před I/O. Stále nejde o server: chybí bind/listen/accept, cesta a oprávnění socketu, peer authorization v request lifecycle, systemd activation i procesní izolace.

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
6. Pád před/po každém trvalém kroku vede k ověřenému resume nebo
   `FAILED_LOCKED`, nikdy k odhadované mutaci.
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
4. Doplnit a otestovat crash recovery bez firewallové mutace.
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

Toto stále není socket server: nevytváří socket, neřeší jeho cestu a práva,
accept loop, timeouty, systemd socket activation ani identitu budoucí služby.
Před transportní implementací musí být explicitně zvolen a zdokumentován
oddělený service account a model přístupu k progress store. Žádné UID není
odhadnuto ani automaticky schváleno.
