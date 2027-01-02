# PULSE Security Desk — założenia i odbiór zmian

**Punkt odniesienia: wydanie 2.23 dla Windows.** Ten dokument służy głównemu agentowi do oceny zmian. [AGENTS.md](AGENTS.md) określa zasady współpracy, [TASKS.md](TASKS.md) zawiera przydziały i dowody odbioru, a [README aplikacji](PULSE/README.md) opisuje obsługę i konfigurację.

## 1. Po co powstał PULSE

PULSE to lokalny panel dla osób monitorujących bezpieczeństwo IT. Zbiera publiczne informacje o podatnościach i incydentach, porównuje je z obserwowanym oprogramowaniem i pomaga wybrać sprawy wymagające uwagi. Każdy może ograniczyć liczbę powiadomień bez utraty dostępu do pełnego zbioru.

Po otwarciu CVE użytkownik powinien szybko ustalić, **którego produktu dotyczy luka, dlaczego widzi ją u siebie, jakie wersje ma w inwentarzu, ile urządzeń może być narażonych i czy podano poprawkę**. Przy braku danych musi wiedzieć, czego jeszcze nie udało się potwierdzić.

Przykład kontrolny z historii projektu. Rekord UVdesk core-framework wspomina Microsoft 365 i PHP. Samo wystąpienie tych nazw nie uzasadnia przypisania luki urządzeniom z Microsoft 365. PULSE powinien pokazać właściwy produkt, zakres wersji UVdesk i powód dopasowania.

## 2. Co zbudowaliśmy

| Etap | Efekt dla użytkownika |
|---|---|
| Fundament i 2.1 | Ciemny dashboard, cykliczne odświeżanie, agregacja CVE i newsów, EPSS, historia wizyt i przeczytania. My threats połączyło Action Required i Watchlist. Morning Brief pozostał podsumowaniem. |
| Rozwój do 2.14 | Reguły produktów i grup, alerty otwierające konkretne wpisy, klikalne statystyki, wersje i warunki ataku, sprawy, zakładki, szkice Outlook, podgląd Teams, opcjonalne konta, pełne wyszukiwanie CVE i biuletyn Zimbry. |
| 2.15 | Lokalny import CSV z Defendera, grupa Defender Inventory, wersje i oszacowanie liczby urządzeń na podstawie ostatniego importu. |
| 2.16 | Osobiste reguły alertów Breaking News według źródeł, kategorii, słów i wykluczeń. |
| 2.17 | Mentioned only, niezależne ukrywanie wzmianek i wyciszanie ich alertów, pomijanie nieuzasadnionych oszacowań urządzeń. |
| 2.23 | Kliknięty alert wyciąga na wierzch okno z PULSE. |
| 2.22 | Koniec powtarzanych alertów ze starej karty, progi alertów tylko w Windows alerts, ustawienia zgodne między kartami. |
| 2.21 | Widoki Basic i Advanced, kolejka Act now / Check today / Later, osobna sekcja Mentioned only, zgłoszenia ze zmianami po zgłoszeniu, wielokrotny wybór filtrów, krótkie okresy i zakres dat. |
| 2.20 | Bazy, profile i logi w folderze `data`, przenoszone przez aktualizator i przy powrocie do starszej wersji. |
| 2.19 | Katalog firmowy poza kodem, przykładowy katalog w paczce, aktualizacje z GitHub Releases w aplikacji i powrót do poprzedniej wersji. |
| 2.18 | Exposure assessment, tabela wersji, etykiety obok CVE, menu Actions, uproszczone filtry, lokalne daty i aktualizator Windows zachowujący dane. |

## 3. Decyzje obowiązujące przy kolejnych zmianach

### D1. Pełny zbiór i osobista kolejka

- Aplikacja startuje w **Basic**. Oba widoki pokazują tę samą kolejkę. **Advanced** tylko dodaje kolumny, filtry i narzędzia. Basic zawsze zaczyna bez filtrów, żeby stary filtr nie ukrył nowych wpisów.
- Kolejka dzieli się według Smart Priority: **Act now** (P0), **Check today** (P1), **Later** (P2 i P3). Nie pokazuje P0 ani P1 w sekcji Later.
- **My threats** jest głównym widokiem do pracy. Watchlista konfiguruje dopasowania. Nie przywracamy drugiej kolejki Action Required. **All vulnerabilities** zachowuje dostęp do wpisów wyciszonych przez użytkownika.
- **Morning Brief** podsumowuje ostatnie 24 godziny, w poniedziałek od piątku 00:00 czasu lokalnego. Gdy jest zapisana poprzednia wizyta, brief liczy zmiany od niej, a nagłówek podaje ten moment. Okres **Since my last visit** wybiera się osobno.
- Licznik w briefie lub **Statistics** ma prowadzić do wpisów, które złożyły się na wynik. Statystyki obsługują 24 h, 7 i 30 dni, lokalną historię i okres od poprzedniej wizyty, gdy jest dostępny.
- Pełny identyfikator CVE przeszukuje całą bazę z pominięciem filtrów. Przy braku rekordu aplikacja próbuje go pobrać. Błąd źródła należy odróżnić od braku wyniku.
- Wiersz listy pokazuje numer CVE, produkt i rodzaj problemu, bez opisu. Opis jest w szczegółach. Rodzaj problemu PULSE ustala z tytułu, CWE i opisu. Gdy się nie da, pokazuje **Not classified**, a nie zgaduje.
- **Reported** oznacza sprawę zgłoszoną poza PULSE. W sprawie zapisuje się stan sygnałów z chwili zgłoszenia (`reported.seen`), a interfejs pokazuje różnice. PULSE wysyła zgłoszenie do Jira tylko po zatwierdzeniu formularza przez użytkownika. Każdy używa własnego tokenu, który nie trafia do przeglądarki ani repozytorium.
- **Bookmarks** i sprawy służą do dalszej pracy. **Read** oznacza zapoznanie się z informacją. Nie potwierdza wdrożenia poprawki ani zamknięcia sprawy.

### D2. Aktualność i wiarygodność

Podstawowe działanie pozostaje bezpłatne. Typowy cykl sprawdzania źródeł trwa 5 minut. Niektóre źródła są sprawdzane rzadziej. Zachowuj poprzednie dane przy awarii i pokazuj stan źródeł. Rozróżniaj publikację, zmianę rekordu, pobranie danych i moment wykrycia sygnału przez PULSE.

Świeże publikacje mają pierwszeństwo. Lista okresu obejmuje też CVE, które w tym czasie dotarły do PULSE najwyżej 7 dni po publikacji. Numer CVE z poprzedniego roku jest normalny przy świeżej publikacji. Domyślnie pomijaj dopiero starsze numery. Wymaga to wiarygodnego momentu pierwszego pobrania (`firstTrusted`). Starsze CVE może wrócić po nowym sygnale, np. wpisie do KEV lub informacji o publicznym exploicie. Samo pobranie starego rekordu nie powinno powodować nowego alertu. Zachowuj odnośnik do źródła i oznaczenia niezweryfikowanych informacji.

### D3. Dopasowanie, priorytet i ekspozycja to trzy osobne oceny

| Etykieta w interfejsie | Jak ją rozumieć |
|---|---|
| Direct · czerwona | Produkt lub identyfikator CPE odpowiada katalogowi. Wymaga uwagi. Nie potwierdza instalacji ani podatności. |
| Possible · pomarańczowa | Dopasowanie wymaga sprawdzenia, np. przy niepełnych danych produktu lub własnym słowie kluczowym. |
| Mentioned · niebieska | Rekord wskazuje inny produkt. W ustawieniach występuje jako Mentioned only. Nie przypisuj urządzeń na podstawie samej wzmianki. |

**Smart Priority** wyliczaj przed progami. W widoku CVE P0 obejmuje dopasowanie katalogowe z KEV lub wykorzystaniem potwierdzonym przez producenta. P1 obejmuje pozostałe takie sygnały, EPSS ≥ 50% albo dopasowanie katalogowe z CVSS ≥ 9 lub publicznym exploitem. P2 obejmuje pozostałe dopasowania watchlisty, CVSS ≥ 9 lub wzrost EPSS o co najmniej 10 punktów procentowych. Pozostałe wpisy trafiają do P3. Zmieniając tę logikę, porównaj klasyfikację widoku z kwalifikacją do alertów.

**Defender** korzysta z ostatniego lokalnego CSV do kolejnego importu. Porównuj wersje tylko dla właściwego produktu. Uwzględniaj granice przedziałów i możliwość powtarzania się urządzeń. Pokazuj przedział, jeśli suma mogłaby zawyżyć wynik. Odróżniaj wersje potencjalnie podatne, poza zakresem, brak danych inwentarza i wynik nieznany. Nie zamieniaj niepewności na zero. Nie wyprowadzaj numeru poprawki z ostatniej podatnej wersji w zakresie domkniętym.

### D4. Użytkownik kontroluje szum

- Grupy pochodzą z aktywnego katalogu. Przykładowy obejmuje 20 produktów w grupach Desktop, Servers i Defender Inventory. Nazw grup i produktów firmowych nie wpisuj do kodu ani dokumentacji. Produkt może należeć do kilku grup. Przy zmianach sprawdź aliasy, CPE i oba mechanizmy dopasowań.
- Progi **My threats** i **Windows banners** działają osobno. Progi banerów ustawia się też w **Windows alerts**. Kolejność: program, grupa, **All software** (`$default` w regułach). Wyjątek produktu ma pierwszeństwo. Auto dziedziczy ostatnio zmienioną regułę grupową dla danego kanału. Zachowuj kolejność grup. Próg CVSS jest włącznie i pomija rekordy bez oceny.
- Domyślnie wzmianki są widoczne i wyciszone. Mają osobną, zwiniętą sekcję z liczbą i wyjaśnieniem oraz własny przycisk nad listą. Nie wliczają się do licznika My threats ani briefu. Sekcja podaje, ile wzmianek ma P0 lub P1. Hide in My threats i Mute alerts są niezależne. Przy mieszanym dopasowaniu nie zgub produktu wskazanego bezpośrednio. Wtyczka lub motyw WordPress z nazwą produktu to wzmianka, chyba że cała nazwa jest zgodna z katalogiem. To samo dotyczy pakietów innego autora i narzędzi „dla” produktu.
- **News** (dawniej Breaking News) obejmuje także incydenty bez CVE. Wyróżniaj publikacje Sekuraka, CERT Polska i Niebezpiecznika. Filtry alertów obejmują wiadomości z ostatnich 48 godzin. Nie ograniczają pełnej listy. Kliknięcie alertu powinno otworzyć konkretny wpis albo całą sygnalizowaną grupę.

### D5. Prywatność i trwałość

Domyślny adres Windows to `127.0.0.1:8765`. Zachowaj kontrole Host, Origin i sesji. Z kontami wspólne są źródła publiczne, prywatne pozostają m.in. ustawienia, historia, sprawy, notatki, zakładki i alerty. Pamiętaj o odrębnym stanie porównawczym alertów. Traktuj treść feedów jako niezaufaną i koduj ją przy wyświetlaniu.

Zachowuj historię przy odświeżeniu i aktualizacji. Numer wydania sam nie zmienia `rev` ani `REV_FORMAT`. Zmiana formatu wymaga testu migracji. Stary wpis o niezmienionej treści ma pozostać przeczytany. Istotna nowa informacja może wymagać ponownej oceny.

Testy wykonuj na danych syntetycznych lub izolowanej kopii. Nie wysyłaj testowych maili, alertów ani postów do rzeczywistych odbiorców. Nie dołączaj do repozytorium lub ZIP-a baz, profili, CSV, logów, kopii, sekretów ani lokalnej konfiguracji.

### D6. Czytelny interfejs i komunikacja

Interfejs pozostaje angielski, ciemny i kompaktowy. Instrukcje i szkice wiadomości są po polsku. W Basic na wierzchu są wyszukiwarka, okres, priorytety i etykiety dopasowań. Advanced dodaje grupy, severity, status i sortowanie, a pozostałe filtry są w More filters. Stan źródeł jest w lewym dolnym rogu. Etykiety mają tekst i kolor. Daty pokazuj lokalnie jako `YYYY-MM-DD, HH:MM`, na listach także `Today, HH:MM` i `Yesterday, HH:MM`. Oznaczanie jako przeczytane można cofnąć.

Panel szczegółów rozdziela ocenę ekspozycji, wersje i warunki ataku. Szkic Outlook podaje produkt, CVE, opis, znane wersje i źródło bez zakładania ekspozycji firmy. Oddzielaj podgląd Teams od wysyłki.

## 4. Mapa kodu i danych

Ścieżki poniżej są względne wobec [PULSE/](PULSE/). Backend Python udostępnia lokalny HTTP. Interfejs HTML, CSS i JavaScript jest w jednym pliku. Od danych publicznych przez dopasowanie do alertów przebiegają dwie ścieżki oceny, w przeglądarce i na serwerze.

| Obszar | Pliki i zależności |
|---|---|
| Serwer i źródła | `pulse.py` uruchamia serwer, pobiera i scala rekordy, obsługuje m.in. `/health`, `/data` i akcje. `vendors.py`, `advisories.json`, `cvenow.py`, `exploits.py` dostarczają dane i sygnały. |
| Widoki i reguły | `index.html` zawiera widoki, filtry, brief, statystyki i ocenę wersji. `inventory.py` wybiera katalog, `catalog.example.json` jest przykładem. `matcher.py` odpowiada za reguły serwera. `defender.py` obsługuje import. |
| Stan i proces obsługi | `state.py`, `accounts.py`, `login.html`, `workflow.py`, `lead.py`, `jira.py` obsługują stan, konta, zgłoszenia Jira, sprawy, historię EPSS, alerty i porównania czasu wykrycia. |
| Kanały | `banner.py`, `notify.py`, `outlook_draft.py`, `teams_preview.py` odpowiadają za powiadomienia i przygotowanie komunikacji. |
| Dystrybucja | `START.cmd` uruchamia, `Accounts.cmd` zarządza kontami, `UPDATE.cmd` wywołuje `updater.py`. `update_service.py` obsługuje `POST /updates`, `github_updates.py` pobiera i sprawdza wydanie. `tools/build_release.py` tworzy ZIP z `release.json`. Opcjonalne wdrożenie kontenerowe opisują `Dockerfile`, `compose.yaml` i README. |

Domyślnie dane są w folderze `data`, przed 2.20 w folderze programu. Wybór zapada w `inventory.data_folder()`, a `updater.data_folder()` musi go powtarzać. Sprawdź też `PULSE_DATA`. W `pulse.sqlite` mieszczą się dane źródłowe i m.in. sprawy właściciela, w `ui_state.sqlite` jego ustawienia i historia. `accounts.sqlite` zawiera dane kont. Dodatkowe konta korzystają z `profiles/<ID>/private.sqlite`. Nie pomijaj pliku kont przy przenoszeniu instalacji.

## 5. Jak koordynator odbiera pracę

### Dobór wykonawców

Zleć tylko obszary potrzebne do konkretnej zmiany. Analityk i recenzent pracują w trybie odczytu. Koordynator prowadzi dokumenty główne, uzgadnia format danych, łączy wyniki i sam rozstrzyga o odbiorze.

| Wykonawca | Dopuszczalny zakres po przydziale | Co przekazuje do integracji |
|---|---|---|
| Interfejs | Jedyny autor całego `index.html`, ewentualnie `login.html` | Stany widoku i scenariusze dla przeglądarki |
| Serwer i źródła | Jedyny autor `pulse.py`, uzgodnione moduły źródeł | Format rekordów, zachowanie API i przykłady błędów |
| Dopasowania i inwentarz | `matcher.py`, `inventory.py`, `catalog.example.json`, `defender.py` | Te same przykłady produktów, progów i zakresów do testów Python i JS |
| Konta i stan | `accounts.py`, `state.py`, `workflow.py`, `lead.py` | Zasady migracji, izolacji profili i zachowania historii |
| Powiadomienia i szkice | `banner.py`, `notify.py`, `teams_preview.py`, `outlook_draft.py` | Przykładowe treści i wyniki z atrap wysyłki |
| Wydanie | Uzgodnione skrypty CMD, aktualizator, pliki kontenera i README aplikacji | Wynik testu paczki i migracji po zakończeniu zmian w plikach objętych manifestem |

Pozostali wykonawcy zgłaszają wymagania autorom wspólnych plików. Jeśli dwie prace dotyczą jednego pliku, zaplanuj je kolejno. Przy zmianach dopasowania porównaj na tych samych danych wyniki Pythona i JS, osobno dla obu kanałów z ich progami.

### Scenariusze odbioru

**Kontrola środowiska Windows.** W PowerShell z katalogu głównego projektu wykonaj poniższe polecenie na czystej kopii wydania z Pythonem 3.11 lub nowszym.

```powershell
.\PULSE\START.cmd --check
```

Oczekuj komunikatu `PULSE environment OK` oraz kodu wyjścia 0. Ta kontrola kończy się przed startem serwera. Nie potwierdza działania przeglądarki, alertów ani migracji. Testy automatyczne w `tests/` obejmują katalog, aktualizator, API aktualizacji i panel wydania. Nie zastępują K1–K7. Dla każdej wybranej próby zapisz procedurę lub dodaj test poza katalogiem wydania.

**Test pełnej aplikacji.** Użyj tymczasowej kopii bez prywatnych danych i osobnego profilu przeglądarki. Samo `PULSE_DATA` zmienia folder danych, lecz pozostawia port 8765. W kopii testowej wybierz wolny port lokalny i dostosuj do niego serwer oraz powiązane adresy testowe. Utrzymaj kontrole Host i Origin. Podstaw atrapy źródeł i wysyłki. Nie zmieniaj portu w wydaniu ani nie zatrzymuj działającej instalacji.

**Test aktualizatora K7.** Użyj oddzielnych, niezmodyfikowanych kopii obsługiwanego wydania i nowej paczki. Dodaj syntetyczne bazy do starej instalacji. W procesie testowym usuń zmienną `PULSE_DATA`. Wywołaj `install(target)` z jawną ścieżką do kopii. W teście podstaw pod `offline()` kontrolę na osobnym porcie lokalnym, raz wolnym i raz zajętym przez proces testowy. Zachowaj oryginalny `pulse.py` i pliki manifestu, bo aktualizator sprawdza ich sumy. Nie uruchamiaj `main()` bez atrap wyboru folderu i uruchamiania procesu. Domyślnie może wybrać rzeczywistą instalację i otworzyć START.cmd na porcie 8765.

Przypisz zadaniu decyzje D1–D7 i wybierz właściwe scenariusze. Dla każdej zmiany zapisz w TASKS.md wynik, środowisko i dowód. Oddziel sprawdzenie kodu od wykonanego testu. Zgłoszenie wykonawcy podlega ocenie koordynatora.

| ID | Próba i oczekiwany wynik |
|---|---|
| K1 · D1, D2 | Ustaw poniedziałek i dodaj wpisy sprzed i po piątku 00:00. Sprawdź granicę briefu, listę z licznika i osobno okres od wizyty. Wyszukaj pełny CVE spoza filtrów. Zasymuluj osobno brak publikacji i awarię źródła. Komunikaty powinny się różnić. |
| K2 · D3, D4 | Porównaj bezpośrednie dopasowanie, samą wzmiankę i wpis mieszany. Sprawdź CVSS równy progowi, niższy i brak oceny. Wycisz alerty bez ukrywania wiersza, potem ukryj go w My threats. Sprawdź All vulnerabilities. Porównuj kwalifikację do alertów. W 2.18 widok rozróżnia P2 i P3, a serwer dla progów alertów traktuje je łącznie. |
| K3 · D3 | Zaimportuj syntetyczny CSV. Sprawdź wersje przed granicą, na granicy i poza nią, brak zakresu i nakładające się liczniki. Po ponownym uruchomieniu wynik i data importu mają pozostać dostępne. |
| K4 · D4, D5 | Zasymuluj wiadomość spełniającą reguły, wykluczenie i duplikat. Sprawdź liczbę alertów, cel kliknięcia pojedynczego i grupowego oraz brak wycieku do drugiego profilu. |
| K5 · D5 | Na kopii oznacz CVE jako Read, ustaw filtr, zapisz notatkę i otwórz drugie konto. Po odświeżeniu i aktualizacji porównaj mapy history/read każdego profilu oraz ustawienia. Potwierdź zachowanie Read dla niezmienionego wpisu i izolację notatki. |
| K6 · D6 | Na szerokim i wąskim ekranie sprawdź wyrównanie etykiet, długie nazwy, sześć wersji, stan Unknown, dostęp do Actions i Sources oraz daty. Obejrzyj szkice bez wysyłania. |
| K7 · D5 | Rozpakuj ZIP do osobnego folderu. Sprawdź START.cmd --check, aktualizację zatrzymanej instalacji i zachowanie przy zajętym porcie, brakującym pliku i błędzie podmiany. Zweryfikuj kopię, integralność ZIP i brak danych prywatnych. |

**Wydanie.** Przed wdrożeniem ustal folder danych i wykonaj spójne kopie SQLite. Zachowaj ścieżkę instalacji i autostart. Nie zatrzymuj nieznanego procesu. Po wdrożeniu porównaj stan z kopią bez przywracania starszych oznaczeń. Sprawdź wersję serwera i UI, README.md i README.html. Sumy w release.json wylicza `tools/build_release.py`. Wersja 2.19 aktualizuje standardowe lokalne instalacje 2.15–2.18 ze znanym plikiem serwera.

**Przykład podziału.** Dla nowej reguły alertów analityk opisuje przypadki graniczne. Koordynator ustala format ustawienia i wartość domyślną. Jeden wykonawca zmienia index.html, drugi matcher.py i workflow.py. Po połączeniu recenzent porównuje K2 i K4. Koordynator sprawdza dowody i zatwierdza wynik. Wpisy do dokumentów głównych pozostają po stronie koordynatora.

### D7. Wspólny kod od 2.19

Firmowy katalog i mapowania importu pozostają lokalne. Repozytorium dystrybucyjne i ZIP zawierają tylko przykład. Aktualizator zachowuje lokalne pliki, ustawienia kanałów, historię Read i profile. Przejście z 2.18 następuje przez UPDATE.cmd. Kolejne stabilne wydania są dostępne po potwierdzeniu w panelu właściciela na Windows. Kod pochodzi z zaufanego repozytorium GitHub Releases. Weryfikuj źródło, wersję, sumę zasobu i manifest. Publikację i wdrożenie odróżniaj od testu na kopii.

- Kolejność katalogów to `config/catalog.local.json`, `catalog.json` ze starszej wersji, `catalog.example.json`. Błąd w pliku firmowym zatrzymuje start. Nie zastępuj go po cichu przykładem.
- Przeglądarka przekazuje tylko wersję i skrót obejrzanego wydania. Adres i identyfikator zasobu zna wyłącznie serwer. Akcje są dostępne bez kont lub dla właściciela.
- Pliki programu są zastępowane. Wszystko, co użytkownik ma edytować, trafia do `config/`. Wyjątkiem jest własny START.cmd.
- Reguły rozróżniające nazwy produktów w matcher.py i index.html oraz kanały porównań Lead time pozostają w kodzie. Nie wskazują grup ani wyposażenia firmy.
- Bazy przełączamy między miejscami jednym przeniesieniem całego folderu. W żadnym momencie program nie może widzieć tylko części baz, bo brak accounts.sqlite wyłącza logowanie. Dawne pliki trafiają do PULSE-backup-*.
- Nowe wydanie może dodawać pliki programu. Nie usuwaj plików z REQUIRED_FILES, bo starszy klient odrzuci paczkę.
- Od 2.19 prace prowadzimy w repozytorium bez historii firmowej. Dawne repozytorium lokalne z tagiem v2.18 zawiera katalog firmowy i nie może zostać wysłane.

## 6. Granice obecnego wydania

Katalog, dane z importu i potwierdzona ekspozycja to różne informacje. Stała integracja z API Microsoft Defender i automatyczny pomiar pierwszego wykrycia w tym systemie były propozycjami. W 2.19 punktem odniesienia jest CSV. Nie zakładaj też dostępu do sesji X ani działającej subskrypcji profili z X. Nowe integracje i zmiany zasad prywatności wymagają osobnej decyzji użytkownika. Nie traktuj propozycji jako otwartych zadań.
