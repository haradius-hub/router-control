# Bezpečnostní testování a penetrační audit

## Účel

Cílem bezpečnostního testování není pouze potvrdit, že router-control funguje v
běžném provozu. Máme se pokusit prokázat, jak lze projekt, jeho výchozí
konfiguraci, administrační rozhraní a podporované služby obejít nebo
kompromitovat — a následně dostat konkrétní, reprodukovatelný seznam oprav.

Projekt počítá s důkladným testováním ve stylu white-hat / red-team. „Plná volná
ruka“ však znamená široký technický rozsah v předem schváleném testovacím
prostředí, nikoli neomezené oprávnění útočit na produkční síť nebo cizí cíle.

## Stupně oprávnění a intenzity

1. **Pasivní audit** – kontrola zdrojového kódu, konfigurace, závislostí,
   oprávnění, otevřených portů a známých CVE. Bez pokusů o průnik.
2. **Aktivní neinvazivní testy** – enumerace služeb, bezpečnostní hlavičky,
   TLS, autentizace, rate limiting a ověření běžných chybných konfigurací.
3. **Plný penetrační test v laboratoři** – pokusy o exploitaci, obejití
   autentizace/autorizace, eskalaci oprávnění, pohyb mezi službami a ověření
   dopadu. Cílem je izolovaná kopie router-control a testovací infrastruktura
   bez produkčních tajemství.
4. **Ověření oprav** – opakování původního testu po opravě a regresní testy,
   které prokážou, že slabina byla odstraněna a oprava nerozbila legitimní
   provoz.

## Laboratorní prostředí

- Přednostně samostatný testovací stroj/VM a oddělená virtuální síť.
- Snapshot před testem a možnost rychlé obnovy.
- Žádné skutečné WAN/PPPoE přihlašovací údaje, produkční klíče, osobní data
  ani přístupové tokeny.
- Testovací účty a syntetická data s minimálními oprávněními.
- Výstupní síťová komunikace omezena na výslovně schválené cíle.
- Produkční router ani domácí síť nejsou cílem exploitačních testů.
- Test nesmí ohrozit dostupnost cizích systémů ani způsobit nevratnou ztrátu
  dat. Destruktivní scénáře se ověřují na obnovitelné kopii.

## Pravidla testu (Rules of Engagement)

Před aktivním testem musí být písemně nebo v auditním záznamu určeno:

- vlastník a přesný rozsah cíle (IP, hostname, VM nebo konkrétní build);
- povolené techniky a časové okno;
- zakázané cíle a síťové rozsahy;
- zda je dovoleno ověřit exploity, eskalaci oprávnění a laterální pohyb;
- limity zátěže, souběžnosti a počtu požadavků;
- podmínky okamžitého zastavení;
- způsob uchování důkazů a nakládání s citlivými daty.

Bez explicitního schválení rozsahu se aktivní test nespustí. Samotné vlastnictví
jednoho serveru automaticky neopravňuje testovat další zařízení nebo služby
v jeho síti.

## Nástroje a agentní testery

Decepticon a podobné multi-agentní nástroje jsou kandidáti pro laboratorní
vyhodnocení, nikoli automaticky důvěryhodné součásti router-control. Před
nasazením ověřit zdrojový kód, licence, závislosti, síťové chování, práci s
tajemstvími, možnost omezit cíle a bezpečnost samotného orchestrátoru/agentů.

Agent nesmí dostat přístup k produkčnímu routeru ani obecný root shell.
Preferovaný model je samostatný jednorázový runner s omezeným účtem, snapshotem,
síťovou politikou allowlist a časovým limitem. Pokud nástroj vyžaduje širší
oprávnění, musí být tato potřeba zdokumentována a izolována uvnitř laboratoře.

## Požadovaný výstup

Každý nález musí obsahovat:

- jednoznačné ID a název;
- cílovou komponentu, verzi a konfiguraci;
- závažnost (Critical / High / Medium / Low / Informational);
- předpoklady a potřebná oprávnění útočníka;
- reprodukovatelné kroky a minimální důkaz;
- dopad na důvěrnost, integritu a dostupnost;
- doporučenou opravu a případné bezpečné mitigace;
- regresní test a výsledek opakovaného ověření;
- informaci, zda jde o potvrzenou zranitelnost, nebo pouze hypotézu.

Citlivé důkazy a případné exploitační artefakty se ukládají odděleně a
nezveřejňují se v běžných CI logách ani veřejných issue.

## Akceptační brána před 1.0

Před vydáním 1.0 musí proběhnout alespoň:

- audit zdrojového kódu a závislostí;
- test autentizace, RBAC a privilegovaného brokeru;
- test hranice mezi core a volitelnými moduly;
- test aktualizace, integrity balíčku a obnovy po přerušení;
- test firewallových transakcí, rollbacku a ochrany proti souběhu;
- test výchozího síťového vystavení a bezpečných konfigurací;
- laboratorní aktivní penetrační test a opakované ověření oprav.

Žádný automatický skener ani skóre benchmarku samo o sobě nedokazuje
bezpečnost. Rozhodující jsou reprodukovatelné nálezy, jejich oprava a
nezávislé ověření. Bezpečnostní testování je opakovatelný proces, ne jednorázová
nálepka „bezpečné“.
