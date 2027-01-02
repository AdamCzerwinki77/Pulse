# Zadania PULSE

Koordynator prowadzi rejestr według [AGENTS.md](AGENTS.md). Decyzje D1–D7 i scenariusze odbioru K1–K7 znajdują się w [PULSE.md](PULSE.md).

## Zakończone · organizacja pracy nad 2.18

| ID | Właściciel | Wynik odbioru |
| --- | --- | --- |
| P-001 | Koordynator | Ustalono cel i scenariusz na podstawie README 2.18. Wszystkie 35 plików w PULSE/ porównano bajt po bajcie z ZIP. |
| P-002 | Analityk | Sprawdzono moduły i zależności. W PULSE.md opisano wspólną logikę dopasowań UI i alertów oraz podział odpowiedzialności. |
| P-003 | Koordynator | Po przeglądzie zasad pracy przez recenzenta oraz jego analizie stanu i aktualizacji uwzględniono ochronę profili i manifest. Zgodne 29 z 29 sum FILES. START.cmd --check zwrócił PULSE environment OK. |

Sprawdzenia dotyczą przygotowania repozytorium. Nie wykonywano pełnego scenariusza w przeglądarce ani aktualizacji instalacji.

### P-004 · dokumentacja koordynatora

- DOC-01 — koordynator, zapis wyłącznie PULSE.md i TASKS.md. Opisać historię 2.18, decyzje D1–D6, podział odpowiedzialności i K1–K7 na podstawie kodu i README.
- DOC-02 — recenzent, tylko odczyt, po DOC-01. Sprawdzić opis wobec kodu, rejestru i AGENTS.md. Odbiór wymaga zgodnych odwołań, mapy wykonawców i weryfikowalnych kryteriów.
- Odbiór — zaakceptowane przez koordynatora po recenzji statycznej. Uzgodniono identyfikatory, dodano tabelę wykonawców i doprecyzowano K1 i K2. Kontrola PowerShell potwierdziła poprawność lokalnych odnośników, obecność D1–D6 i K1–K7 oraz wskazanych modułów. Scenariusze są planem weryfikacji przyszłych zmian. W tym zadaniu nie uruchamiano aplikacji.

### P-005 · gotowość do pracy z głównym czatem

- Cel — sprawdzić, czy nowy koordynator potrafi wznowić zadania, rozdzielić zapis i bezpiecznie sprawdzić wydanie zgodnie z D5 i sekcją 5 PULSE.md.
- P-005A — analityk z nowego kontekstu, tylko odczyt. Wskazał luki w przekazaniu pracy, porównywaniu plików bez HEAD oraz izolacji portu.
- P-005B — koordynator po analizie, zapis w AGENTS.md, PULSE.md i TASKS.md. Uzupełnić instrukcje i zweryfikować stan wydania.
- P-005C — recenzent po P-005B, tylko odczyt. Sprawdzić spójność instrukcji i możliwość przejęcia zadania bez historii rozmowy.
- Odbiór — zaakceptowane po niezależnej recenzji. Rozdzielono test serwera i aktualizatora K7 z uwagi na sumy plików oraz automatyczne uruchamianie START.cmd. Na Windows potwierdzono poprawność odnośników, modułów, D1–D6, K1–K7 oraz 29/29 sum FILES. Na tymczasowej kopii START.cmd --check zwrócił PULSE environment OK i kod 0. Nie wykonywano testów funkcjonalnych ani wdrożenia. Podczas odbioru Git nie miał jeszcze pierwszego commitu.

### P-006 · lokalna wersja bazowa 2.18

- Koordynator · D5. Do pierwszego commitu wybrano 35 plików wydania i 5 plików organizacyjnych. Zweryfikowano 29 sum manifestu, pusty szablon konfiguracji i wykluczenia danych prywatnych.
- Punkt odniesienia do kolejnych porównań to lokalny tag `v2.18`. Weryfikacja przez `git log -1 v2.18` oraz `git diff v2.18`. Nowe pliki sprawdzaj dodatkowo przez `git status --short`.

## Zakończone · przygotowanie osobnego repozytorium

### P-007 · przygotowanie do prywatnego GitHub

- Cel D5 — przygotować repozytorium lokalnie, bez publikacji. Zachować punkt odniesienia v2.18.
- P-007A — analityk, tylko odczyt. Wskazać dane prywatne w plikach i historii.
- P-007B — koordynator, README.md w katalogu głównym, .gitignore i TASKS.md. Sprawdzić zawartość, reguły wykluczeń i wersję przeznaczoną do wysłania po ustaleniu zakresu.
- P-007C — recenzent po P-007B, tylko odczyt. Zweryfikować granice publikacji i spójność plików. Kryterium odbioru obejmuje sprawdzenie historii, odnośników, manifestu i braku wysyłki.
- Stan — lokalne przygotowanie sprawdzone. Recenzent potwierdził 7 lokalnych odnośników README, 29/29 sum manifestu i reguły wykluczeń. Nie skonfigurowano zdalnego repozytorium i niczego nie wysłano.
- Decyzja użytkownika — wariant A. Odrębne repozytorium Sample bez wcześniejszej historii i prywatnego katalogu. Zachować aplikację lokalną i tag v2.18.
- P-007D — analityk odczytał zależności katalogu. Koordynator przygotował oddzielny folder Pulse-GitHub, przykładowe grupy, filtrowanie, instrukcję i ochronę aktualizatora. P-007E — recenzent potwierdził 23 sumy i wskazał konflikt konfiguracji kontenerów. Rozdzielono projekt, obraz, kontener i wolumen Compose.
- Odbiór — nowy commit 5e072aa na main w osobnym repozytorium. START.cmd --check, syntetyczny import CSV w Edge, trzy grupy, granice wersji, kontrola manifestu i odrzucenie innej edycji przed zapisem przeszły. Kontenera nie uruchamiano. Brak wysyłki do GitHub.

## Zakończone · PULSE 2.19

### P-008 · jeden kod i konfiguracja lokalna

- D3–D7, K2–K7. Integracja: `inventory.py`, `defender.py`, `matcher.py`, `pulse.py`, `update_service.py`, `tools/build_release.py`, dokumentacja i CI.
- P-008A–C — przejęte z poprzedniej sesji. Poprawiono odrzucanie wydań z nowymi plikami, rozpoznawanie wolnego portu po zamknięciu serwera i ponowne uruchomienie po błędzie.
- P-008D — na kopii 2.18 z danymi syntetycznymi wykonano 2.18 → 2.19 z ZIP i 2.19 → próbne 2.20 z przeglądarki, z atrapą GitHuba i oczekiwania na proces Windows. Zachowano 300 z 300 produktów, reguły grup, Read i mapowanie Defendera.
- P-008E — recenzent zgłosił osiem problemów z odzyskiwaniem, rollbackiem, własnymi kanałami RSS i Dockerem. Wszystkie poprawiono. Odzyskiwanie, rollback, kanały i dysk bez twardych dowiązań mają testy. Ponownej recenzji poprawek nie wykonano.
- Dowód — 28 testów Python i `edge219.py` w Chromium na Linuksie.

## Otwarte zadania

### P-013 · PULSE 2.23, alert w otwartym oknie

- D4, K5. Koordynator. Użytkownik potwierdził, że po 2.22 alerty się nie powtarzają. Zgłosił, że **Open PULSE** nadal otwiera nową kartę mimo otwartej.
- Przypuszczenie, niepotwierdzone: w Windows zasłonięta lub zminimalizowana karta jest dla przeglądarki ukryta, więc rozpoznanie po widoczności zawodzi.
- Kryteria: kliknięcie banera wyciąga okno z PULSE i pokazuje w nim alert. Bez takiego okna lub przy niezapisanych zmianach otwiera się nowa karta.
- Na prośbę użytkownika: News w Basic bez przycisków źródeł. Kolejność bez zmian: polskie serwisy, potem najnowsze.
- Dowód: testy Windows w GitHub Actions dla d8826d1, w tym `tests/open_tab_windows.py`: prawdziwy Edge i kliknięcie w baner przy oknie zminimalizowanym, zasłoniętym i z inną kartą na wierzchu. Na Linuksie 70 testów Python, 159 sprawdzeń widoku, `edge219.py`, aktualizacja 2.22 → 2.23 i powrót. Zmiana bez niezależnej recenzji.

### P-012 · PULSE 2.22, powtarzane alerty

- D4, K5. Koordynator. Zgłoszenie użytkownika: ten sam zbiorczy alert wraca co kilka minut, progi grup są w dwóch miejscach.
- Przyczyna odtworzona testem: karta otwarta przed zmianą progów wysyłała stare reguły przy każdym sprawdzeniu i przywracała je na serwerze.
- Kryteria: stara karta nie zmienia reguł, pokazany alert nie wraca bez zmiany wpisu, także po błędzie dostarczenia (najwyżej 3 próby). Progi alertów tylko w **Windows alerts**, istniejące reguły zachowane.
- Dowód (Linux, Chromium, dane syntetyczne): 67 testów Python, 154 sprawdzenia widoku, 15 sprawdzeń z dwiema kartami, `edge219.py`, aktualizacja 2.20 → 2.22 i 2.21 → 2.22 z przycisku oraz powrót. Niezależna recenzja zgłosiła 6 usterek i 5 drobnych uwag. Poprawione oprócz jednej: przy włączonym ntfy nieudany baner może wysłać to samo na telefon do 3 razy. Ponownej recenzji nie wykonano.
- Testy Windows przeszły dla cb98b80. Dodane przed publikacją na prośbę użytkownika: kliknięcie alertu zostawia jedną kartę. Sprawdzone w oknie Chromium (Linux): karta na wierzchu, w tle, z listą powiadomień i z niezapisanym Watchlist. Edge w Windows niesprawdzony, zmiana bez niezależnej recenzji.
- Pozostało: próba użytkownika w Windows.

### P-011 · PULSE 2.21, odświeżenie interfejsu

- D1–D6, K1, K2, K5, K6. Koordynator, gałąź release/2.21. Podstawa: uwagi zespołu po próbach 2.18 i wybrany przez użytkownika układ C w obu widokach.
- Zakres: `index.html`, `workflow.py` (stan zgłoszenia w sprawie), `edge219.py`, `test_workflow.py`, dokumentacja.
- Kryteria: Direct, Possible i Mentioned widoczne w Basic. Wzmianki podpisane i zrozumiałe bez instrukcji. Zachowane Read, sprawy, zakładki i ustawienia po aktualizacji z 2.20.
- Poza zakresem: przewodnik ze zrzutami (później). Tworzenie zgłoszeń Jira weszło do 2.21 na prośbę użytkownika.
- Dowód (Linux, Chromium, dane syntetyczne): 40 testów Python, `edge219.py`, 124 sprawdzenia widoku, szerokości 480–1920 px, aktualizacja 2.20 → 2.21 z przycisku i powrót do 2.20 z zachowaniem Read, zakładek, spraw i ustawień.
- Niezależna recenzja zgłosiła 10 usterek i trzy drobne uwagi. Koordynator poprawił wszystkie i dodał sprawdzenia. Ponownej recenzji nie wykonano.
- Przy okazji: do 2.20 domyślny filtr ukrywał świeże CVE z numerem z poprzedniego roku. Poprawione w 2.21.
- Gałąź wysłana za zgodą użytkownika. Testy Windows w GitHub Actions przeszły dla 19b4b30. Użytkownik potwierdził aktualizację 2.20 → 2.21 na kopii w Windows.
- Uwagi z próby, wprowadzone: wiersz bez opisu (CVE, produkt, rodzaj problemu), wyszarzone przeczytane, mniejszy pasek wzmianek, filtr statusu w Basic, **All** w Morning Brief.
- Uwagi z drugiej próby, wprowadzone: pasek wzmianek na całą szerokość, równe przyciski briefu, **Older CVE IDs** widoczne w obu widokach, **Actions** w obu widokach. **Create Jira ticket** tylko jako przycisk.
- Trzecia próba: jednakowe wymiary kontrolek i czcionek w grupach oraz Jira przez API (`jira.py`, własny token każdej osoby). Kryteria: token nie trafia do przeglądarki, logów ani repozytorium, tylko `*.atlassian.net`, nic nie jest wysyłane bez zatwierdzenia, brak cichych duplikatów.
- Dowód trzeciej próby (Linux, Chromium, syntetyczna Jira): 55 testów Python, `edge219.py`, 142 sprawdzenia widoku, aktualizacja 2.20 → 2.21 i powrót. Niezależna recenzja zgłosiła 11 usterek, m.in. możliwy duplikat po utraconej odpowiedzi. Koordynator poprawił wszystkie i dodał testy. Ponownej recenzji nie wykonano.
- Testy Windows w GitHub Actions przeszły dla 6ded43b, razem z szyfrowaniem tokenu Jira. Użytkownik połączył prawdziwą Jira i utworzył próbne zgłoszenie. Zgodził się na scalenie do main i publikację 2.01.2027.
- Uwagi przed publikacją, wprowadzone: wtyczki WordPress z nazwą produktu są wzmianką (na próbce 1500 rekordów CVE List rozpoznano 142 z 142 wtyczek, bez pomyłek), progi alertów dla całości, grup i programów w **Windows alerts**.
- Dowód: 61 testów Python, 154 sprawdzenia widoku, 432 zgodne wyniki serwera i przeglądarki, `edge219.py`. Niezależna recenzja zgłosiła 6 usterek (m.in. utrata oczekujących alertów przy zapisie ustawień). Poprawione z testami, ponownej recenzji nie wykonano.
- Przegląd przed publikacją na prawdziwych CVE: w ostatnich 24 h żadna wtyczka nie miała błędnego Direct. W 7 dniach były błędne Direct dla pakietów innych autorów i narzędzi „dla” produktu, dodana reguła. Serwer i przeglądarka dały ten sam wynik na 7384 rekordach. Znane wyjątki, które zostają Direct: autor z nazwą produktu w swojej nazwie oraz nazwy bez myślnika, np. „Another Redis Desktop Manager”.
- Pozostało: publikacja wydania przez użytkownika, powrót do 2.20 w Windows i budowa kontenera.

### P-010 · PULSE 2.20, folder data

- D5, D7, K5, K7. Koordynator, gałąź release/2.20. Bazy, profile i logi w `data/`, migracja, powrót do starszej wersji i ponowna aktualizacja.
- Gotowe: implementacja, 35 testów, próba 2.18 → 2.19 → 2.20 → 2.19 na danych syntetycznych w Linuksie, 318 punktów przerwania bez utraty danych. Trzy usterki z niezależnej recenzji (ręcznie przeniesione bazy) poprawione, poprawki sprawdził koordynator.
- Windows: UPDATE.cmd na kopii instalacji użytkownika z 2.19 do 2.20, bazy przeniesione do data, oznaczenia Read, zakładki i sprawy widoczne, 30/30 źródeł. Oryginał bez zmian.
- Użytkownik zgodził się na publikację 30.12.2026.
- Wydanie v2.20 opublikowane 30.12.2026, SHA-256 zgodny z paczką po testach na Windows w GitHub Actions. Update now z 2.19 do 2.20 zadziałał na instalacji użytkownika.
- Pozostało: próba powrotu (UPDATE.cmd --rollback) na Windows i budowa kontenera.

### P-009 · odbiór na Windows i publikacja 2.19

- Zależy od zgody użytkownika na wysłanie kodu oraz decyzji, czy repozytorium ma być publiczne.
- Zamknięte 30.12.2026. Osobnego wydania v2.19 nie ma, zmiany weszły do v2.20. Testy na Windows wykonano w P-010.

## Szablon zadania

- ID, stan i wynik oczekiwany przez użytkownika —
- Cel, decyzja lub reguły z PULSE.md —
- Właściciel, zależności i pliki do zmiany —
- Ostatni potwierdzony krok, następny krok, blokady i nadal przydzielone pliki —
- Niewykonane testy i powód —
- Kryteria odbioru i przykładowe dane —
- Wynik testów oraz uwagi recenzenta —
- Decyzja koordynatora po sprawdzeniu całości i pozostałe ograniczenia —
