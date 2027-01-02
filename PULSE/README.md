# PULSE 2.23 · Security Desk

**PULSE zbiera nowe podatności i wiadomości o incydentach w jednym lokalnym dashboardzie.** Pobiera je bezpośrednio z oficjalnej listy CVE, komunikatów producentów, katalogów wykorzystywanych luk i serwisów branżowych. Na początek otwórz **My threats**. Zobaczysz wpisy powiązane z oprogramowaniem z Twojego katalogu. PULSE porównuje publiczne zgłoszenia z listą produktów. Nie skanuje Twojej stacji.

**Windows 10/11** · **Python 3.11+** · **Edge lub Chrome** · **Dostęp do internetu** · opcjonalnie **Docker w WSL** do pracy w tle


## Co nowego w 2.23

- **Alert w otwartym oknie.** Kliknięcie powiadomienia wyciąga na wierzch okno przeglądarki z PULSE, także zasłonięte lub zminimalizowane, i pokazuje w nim alert.
- **Prostsze News w Basic.** Został wybór okresu i statusu, a przyciski źródeł są w **Advanced**. Polskie serwisy nadal są na górze.

## Co nowego w 2.22

- **Koniec powtarzanych alertów.** Karta PULSE otwarta przed zmianą progów przywracała stare reguły i te same wpisy wracały w powiadomieniach.
- **Jedno miejsce na alerty.** Progi dla grup i programów są tylko w **Windows alerts**. **Watchlist** decyduje o **My threats**.
- **Jedna karta.** Kliknięcie powiadomienia nie zostawia kolejnych kart PULSE.
- **Karty są zgodne.** Zmiana ustawień w jednej karcie od razu działa w pozostałych.

## Co nowego w 2.21

- **Dwa widoki.** PULSE startuje w prostym **Basic**. **Advanced** dodaje kolumny, filtry i narzędzia. Wybór zapamiętuje się dla każdej osoby.
- **Kolejka dnia.** Wpisy są podzielone na **Act now**, **Check today** i **Later**. Etykiety **Direct**, **Possible** i **Mentioned** widać przy każdym wpisie.
- **Osobna sekcja wzmianek.** **Mentioned only** zbiera CVE innych produktów, w których Twój produkt jest tylko wymieniony w opisie.
- **Zgłoszenia.** **Mark as reported** oznacza CVE jako zgłoszone. PULSE pokaże, gdy później pojawi się exploit, poprawka, wpis do KEV lub nowa ocena. **Find in Jira** wyszukuje numer CVE w Twoich projektach Jira, a **Create Jira ticket** przygotowuje nowe zgłoszenie.
- **Wygodniejsze przeglądanie.** Kilka priorytetów i grup naraz, okresy 1, 2 i 8 godzin, własny zakres dat, zapisane widoki, **Undo** po oznaczeniu wpisów jako przeczytane i automatyczne przewinięcie do otwartego wpisu.
- **Przełom roku.** Lista pokazuje też nowe CVE z numerem z poprzedniego roku. Wcześniej w styczniu domyślny filtr je ukrywał.
- **Newsy jak alerty.** Lista ze streszczeniem, statusem przeczytania i zakładkami.

## Co nowego w 2.20

- **Dane w jednym miejscu.** Bazy, profile i logi leżą w folderze `data`, a konfiguracja firmowa w `config`. Aktualizacja przenosi je sama. Nie przenoś ich ręcznie.
- **Prosta kopia zapasowa.** Zamknij PULSE i skopiuj foldery `data` oraz `config`.

## Widok szczegółów

Kliknij wpis. Lista przewinie się tak, aby pokazać całe szczegóły. **Why you see it** wyjaśnia dopasowanie, a **Seen by PULSE** podaje, kiedy PULSE pierwszy raz zobaczył to CVE. Przy wpisach z pierwszego pobrania danych ten moment nie jest znany. Znaczenie etykiet i priorytetów opisuje **Guide** w lewym panelu.

Panel **Exposure assessment** pokazuje ocenę dopasowania i dane Defendera. Tabela zawiera do pięciu wersji, najpierw te w podatnym zakresie. **Show all versions** rozwija resztę. **In range** oznacza zgodność z zakresem wersji. **Outside** oznacza wersję poza zakresem. **Unknown** oznacza brak podstaw do rozstrzygnięcia. Sekcja **Who is exposed** pojawia się tylko przy dostępnych informacjach. Rozwiń **Attack conditions**, aby sprawdzić szczegóły CVSS.

Pod opisem są **Sources** z odnośnikami do NVD, CVE.org i producenta oraz przyciski zgłoszenia, przeczytania, zakładki i **Actions**. **Actions** rozwija **Draft in Outlook**, **Draft for Teams**, **Find in Jira** i **Create Jira ticket**. W widoku Advanced są tam też **Case**, **Check versions** i **EPSS history**. Czas jest lokalny.

## Pierwsze pięć minut z PULSE

1. Zacznij od sekcji **Act now** w **My threats**, potem przejrzyj **Check today**. Jeśli lista jest pusta, wybierz dłuższy okres obok nagłówka.
2. Otwórz wpis. Porównaj produkt, **Affected versions** i **Fixed versions** ze swoją instalacją.
3. Po zgłoszeniu sprawy kliknij **Mark as reported** i opcjonalnie wklej link do Jira. Po przejrzeniu kliknij **Mark read**.
4. W **News** sprawdź doniesienia o incydentach. W **Settings → Windows alerts** możesz przetestować powiadomienia i włączyć je dla swojego profilu.

**Co dostajesz w ZIP-ie?** Program, przykładowy katalog produktów i instrukcję. Przy pierwszym uruchomieniu PULSE pobiera publiczne dane. Każda instalacja ma własną historię, sprawy i ustawienia. Liczby urządzeń pojawią się po [imporcie CSV z Defendera](#import-csv-z-microsoft-defender). Możesz zacząć przegląd CVE od razu po pobraniu źródeł.

## Uruchomienie

PULSE można uruchomić na dwa sposoby. **START.cmd** to najprostszy start, ale PULSE działa tylko przy otwartym oknie konsoli. **Docker w WSL** trzyma PULSE w tle także po zamknięciu wszystkich okien, z logami i automatycznym restartem, zob. [Działanie w tle: Docker w WSL](#działanie-w-tle-docker-w-wsl). Interfejs, dane i funkcje są w obu wariantach te same.

1. Zainstaluj **Python 3.11 lub nowszy** z python.org, jeśli go nie masz. Domyślna instalacja zawiera wymagany moduł tkinter i polecenie `py`.
2. Rozpakuj cały ZIP do własnego lokalnego folderu z prawem zapisu, np. `C:\Users\<login>\PULSE`. Nie uruchamiaj PULSE bezpośrednio z archiwum ani z dysku sieciowego.
3. Otwórz folder **PULSE** i kliknij dwukrotnie **START.cmd**. Okno konsoli możesz zminimalizować, ale go nie zamykaj.
4. W przeglądarce otworzy się [PULSE na tym komputerze](http://127.0.0.1:8765/). Pierwsze pobranie danych trwa kilka minut. Kliknij **Sources** w lewym dolnym rogu, żeby sprawdzić, które źródła odpowiedziały.

Bez konfiguracji firmowej działa przykładowy katalog 20 produktów w grupach **Desktop**, **Servers** i **Defender Inventory**.

### Konfiguracja firmowa

1. Otrzymaj od osoby prowadzącej PULSE pliki `catalog.local.json` i `defender.local.json`. Przekazujcie je wewnętrznym kanałem, np. przez Teams lub SharePoint.
2. Utwórz w folderze PULSE podfolder `config` i umieść w nim oba pliki.
3. Uruchom PULSE ponownie. Grupy z katalogu pojawią się w filtrze **Group** w widoku Advanced.

Po aktualizacji z 2.15–2.18 ten folder powstaje sam. PULSE szuka katalogu kolejno w `config/catalog.local.json`, `catalog.json` ze starszej wersji i `catalog.example.json`. Uszkodzony plik firmowy zatrzymuje start i komunikat wskazuje, co poprawić.

### Aktualizacja do nowej wersji

**Pierwsze przejście z 2.15–2.18 (Windows)**

1. Zamknij kartę PULSE i konsolę poprzedniej wersji, także w WSL. Port 8765 musi być wolny.
2. Rozpakuj cały ZIP w osobnym folderze obok dotychczasowej instalacji. Zostaw stary folder na miejscu.
3. W nowo rozpakowanym folderze PULSE kliknij dwukrotnie **UPDATE.cmd**. Jeśli pojawi się okno wyboru, wskaż dotychczasowy folder z START.cmd i bazami. Przy pierwszej instalacji użyj **START.cmd**.
4. Aktualizator tworzy prywatną kopię PULSE-backup-* obok poprzedniej instalacji i przenosi katalog do folderu `config`, a bazy do folderu `data`. Następnie podmienia pliki programu, porównuje ustawienia i oznaczenia Read dla każdego profilu i uruchamia PULSE ze starej lokalizacji. Jeśli masz własny START.cmd, uruchom go ręcznie. Kopia zawiera dane użytkowników. Nie wysyłaj jej innym.

Skrypt nie zatrzymuje procesów. Przy błędzie podmiany próbuje przywrócić poprzednie pliki programu. Nie zastępuje baz starszymi kopiami.

**Kolejne wersje.** PULSE sprawdza GitHub przy otwarciu strony i co 6 godzin. Gdy pojawi się nowe wydanie, zobaczysz pasek z przyciskami **View changelog** i **Later**.

1. Zapisz pracę w innych kartach i kliknij **View changelog**.
2. Kliknij **Update now** i potwierdź. PULSE pobiera paczkę, sprawdza sumy SHA-256, zamyka się, wykonuje kopię, podmienia program i uruchamia się ponownie.
3. Po restarcie strona odświeży się sama. Przy włączonych kontach zaloguj się ponownie. Aktualizację może uruchomić tylko właściciel.

Aktualizator wykrywa zmodyfikowany `pulse.py` i odmawia aktualizacji z poziomu strony. Zmiany w pozostałych plikach programu zostaną zastąpione, a ich kopia trafi do PULSE-backup-*. Własny START.cmd pozostaje bez zmian.

**Powrót do poprzedniej wersji.** Zamknij PULSE. W terminalu w folderze instalacji uruchom `.\UPDATE.cmd --rollback`, a potem START.cmd. Przywracane są pliki programu z ostatniej kopii. Bazy i folder `config` pozostają bieżące. Przy powrocie do wersji starszej niż 2.20 skrypt przenosi bazy z `data` z powrotem do folderu programu. Własny START.cmd również. Wersja 2.18 czyta katalog z `catalog.json`, więc zostaw ten plik po migracji.

**Przerwana aktualizacja.** Jeśli okno zamknięto w trakcie podmiany, uruchom ponownie **UPDATE.cmd** z rozpakowanej paczki. Skrypt najpierw przywróci poprzedni program z kopii, a potem dokończy aktualizację.

**Własny folder PULSE_DATA.** Użyj aktualizacji ręcznej. Zatrzymaj PULSE, wykonaj kopię folderu danych i zachowaj razem pliki pulse.sqlite, ui_state.sqlite, accounts.sqlite (jeśli istnieje) oraz katalogi profiles i config. Pominięcie bazy kont może wyłączyć wymóg logowania. Katalog firmowy umieść w podfolderze `config` wewnątrz PULSE_DATA.

### Repozytorium prywatne

Wydania z publicznego repozytorium nie wymagają logowania. Przy prywatnym każdy użytkownik potrzebuje dostępu do repozytorium. Najprościej zainstalować GitHub CLI i wykonać `gh auth login`. Można też ustawić zmienną środowiskową `PULSE_GITHUB_TOKEN` z tokenem ograniczonym do odczytu zawartości tego repozytorium. Nie zapisuj tokenu w plikach ani na czacie.

## Konta lokalne na Windows

Domyślnie PULSE działa bez logowania. Od wersji 2.12 ustawienia i historia są przechowywane w lokalnych bazach. Przy aktualizacji zachowaj komplet baz opisany powyżej.

1. Opcjonalnie uruchom **Accounts.cmd** z folderu działającego PULSE. Pierwsze konto zostaje właścicielem istniejących danych. Utwórz je samodzielnie przed udostępnieniem aplikacji. Użyj nazwy z 2–40 liter alfabetu angielskiego, cyfr, kropek, myślników lub podkreśleń oraz hasła o długości co najmniej 15 znaków.
2. Odśwież kartę i zaloguj się. Aby dodać następną osobę, ponownie uruchom **Accounts.cmd** i potwierdź hasłem właściciela. Użytkownik może sam wpisać swoje nowe hasło. Program nie wyświetla wpisywanych znaków.
3. Wyloguj się przyciskiem **Sign out**. W jednym profilu przeglądarki działa jedna sesja. Do równoczesnej pracy użyj oddzielnych profili. Sesja wygasa po 12 godzinach lub restarcie serwera.

Każde konto ma własne progi, historię wizyt, stan przeczytania, sprawy, notatki, linki Jira i zakładki. Wspólne są publiczne źródła, historia sygnałów i katalog produktów. Nowe konto otrzymuje ustawienia domyślne. W trybie kont powiadomienia **Private alerts** pojawiają się tylko wewnątrz otwartej, zalogowanej aplikacji. Wysyłka do Teams i ntfy jest wyłączona. Podgląd Teams pozostaje dostępny.

Konta rozdzielają dane w aplikacji. Nie chronią plików przed osobą mającą dostęp do folderu PULSE lub uprawnienia administratora Windows. Nie udostępniaj portu 8765 w sieci ani folderu z danymi. Przechowuj hasło właściciela w bezpiecznym miejscu. Nie ma automatycznego odzyskiwania hasła.

### Import z przeglądarki po aktualizacji z wersji 2.11 lub starszej

Otwórz PULSE w dawnym profilu i pod dawnym adresem, nawet jeśli pierwsze uruchomienie było w innej przeglądarce. Wybierz **Settings → Watchlist → Import browser data**. Sprawdź liczbę ustawień i oznaczeń, następnie wybierz **Import and reload**. PULSE zastąpi odpowiednie ustawienia watchlisty i widoku, doda brakujące oznaczenia przeczytania i pozostawi sprawy bez zmian. Import jest dostępny w trybie bez kont lub dla właściciela. Przeglądarka musi nadal zawierać stare dane.

## Działanie w tle: Docker w WSL

W tym wariancie PULSE działa w kontenerze Docker w WSL (Linux w Windows). Wraca sam po awarii i restarcie Dockera, a dane i logi trzyma w wolumenie Dockera. Do instalacji nie są potrzebne żadne skrypty Windows ani prawa administratora poza samą instalacją WSL. Banery pokazuje przeglądarka jako powiadomienia systemowe, dopóki karta PULSE jest otwarta (może być w tle).

**Jednorazowa instalacja** (ok. 15 minut):

1. W PowerShell uruchomionym jako administrator wpisz `wsl --install -d Ubuntu` i uruchom komputer ponownie. Przy pierwszym starcie Ubuntu podaj nazwę użytkownika i hasło dla Linuksa. Jeśli WSL jest już zainstalowany przez IT, pomiń ten krok.
2. W terminalu Ubuntu sprawdź, czy włączony jest systemd: `cat /etc/wsl.conf` powinno pokazać `systemd=true`. Jeśli nie, wpisz `printf '[boot]\nsystemd=true\n' | sudo tee /etc/wsl.conf`, a w PowerShell `wsl --shutdown`.
3. Zainstaluj Docker Engine: `curl -fsSL https://get.docker.com | sudo sh`, potem `sudo usermod -aG docker $USER`. Zamknij i otwórz terminal Ubuntu ponownie. Docker uruchamia się teraz sam przy każdym starcie Ubuntu.
4. Pobierz z GitHuba źródła wydania (**Source code**), bo paczka PULSE-*.zip nie zawiera plików Dockera. Rozpakuj je i umieść podfolder PULSE w Windows, np. `C:\Users\<login>\PULSE`. W terminalu Ubuntu przejdź do niego: `cd /mnt/c/Users/<login>/PULSE`.
5. Skopiuj ustawienia: `cp .env.example .env` i uzupełnij w `.env` to, czego używasz (klucz NVD, token VulnCheck, Teams, ntfy). Wszystkie pola są opcjonalne.
6. Uruchom PULSE: `docker compose up -d --build`. Po minucie otwórz [PULSE](http://127.0.0.1:8765/) w przeglądarce Windows.
7. Kliknij **Settings → Windows alerts → Test banner** i zezwól stronie na powiadomienia. Po chwili zobaczysz powiadomienie PULSE. Potem kliknij **Save & enable alerts**.

**Żeby WSL nie wyłączał się po zamknięciu terminala.** WSL domyślnie zatrzymuje Ubuntu kilkanaście sekund po zamknięciu ostatniego okna, a razem z nim PULSE. Utwórz w Notatniku plik `%UserProfile%\.wslconfig` (np. `C:\Users\<login>\.wslconfig`) z treścią poniżej, a potem w PowerShell wpisz `wsl --shutdown`:

```
[general]
instanceIdleTimeout=-1

[wsl2]
vmIdleTimeout=-1
```

Te ustawienia działają w Windows 11 z aktualnym WSL (`wsl --version`, `wsl --update`).

**Po włączeniu komputera** WSL nie startuje sam. Wystarczy raz otworzyć Ubuntu z menu Start i zamknąć okno: Docker uruchomi PULSE, a dzięki `.wslconfig` WSL zostanie w tle. Żeby nie robić tego ręcznie, możesz w **Terminalu Windows** w **Ustawieniach → Uruchamianie** ustawić Ubuntu jako profil domyślny i włączyć opcję uruchamiania przy starcie komputera (po angielsku **Launch on machine startup**). To ustawienie samego Terminala Windows, bez żadnych skryptów. Jeśli firma ma licencję Docker Desktop, możesz go użyć zamiast Docker Engine w WSL: sam startuje z Windows, a kontener PULSE wróci razem z nim.

**Katalog z wersji 2.18.** Przed podmianą plików utwórz konfigurację poleceniem `python3 <nowy folder>/inventory.py <stary folder>`. Skopiuj powstały folder `config` do wolumenu poleceniem z tabeli poniżej.

**Przeniesienie danych z Windows.** Po zatrzymaniu obu instancji zachowaj komplet baz i katalog profili zgodnie z sekcją o aktualizacji. W kontenerze dane znajdują się w wolumenie pod `/data`. Przed nadpisaniem danych docelowych wykonaj kopię zapasową.

**Na co dzień:**

| Zadanie | Polecenie (terminal Ubuntu, folder PULSE) |
| --- | --- |
| Stan kontenera | `docker compose ps` (powinno być `healthy`) |
| Log na żywo | `docker compose logs -f` |
| Log z pliku (5 plików po 5 MB) | `docker compose exec pulse tail -n 200 /data/logs/pulse.log` |
| Aktualizacja | podmień pliki programu na nowe źródła, potem `docker compose up -d --build` |
| Konfiguracja firmowa | `docker compose cp config/. pulse:/data/config`, potem `docker compose restart` |
| Restart | `docker compose restart` |
| Zatrzymanie | `docker compose down` (dane zostają w wolumenie `pulse-data`) |
| Kopia zapasowa | `docker compose exec -T pulse python -c "import sqlite3;s=sqlite3.connect('/data/pulse.sqlite');d=sqlite3.connect('/data/backup.sqlite');s.backup(d);d.close()"`, potem `docker compose cp pulse:/data/backup.sqlite ./pulse-backup.sqlite` |

Port PULSE jest dostępny tylko z tego komputera (`127.0.0.1:8765`). Kontener działa jako zwykły użytkownik, nie root. **Draft in Outlook** otwiera szkic przez przeglądarkę (link `mailto:`), bo kontener nie może sam uruchomić Outlooka.

**Firmowe proxy.** Jeśli internet działa tylko przez proxy, dopisz w `.env` linię `HTTPS_PROXY=http://adres-proxy:port`. Jeśli proxy podmienia certyfikaty (inspekcja TLS), dodaj w `compose.yaml` w sekcji `volumes` plik z firmowym certyfikatem CA, np. `- ./firma-ca.pem:/certs/ca.pem:ro`, a w `.env` linię `SSL_CERT_FILE=/certs/ca.pem`. Sam Docker potrzebuje dostępu do `registry-1.docker.io`, żeby pobrać obraz Pythona. Jeśli Docker Hub odrzuca pobieranie (limit zapytań lub blokada), wskaż firmowe lustro rejestru: `PYTHON_IMAGE=<lustro>/python:3.12-slim docker compose up -d --build`.

## Poranny przegląd

- **Morning Brief** obok wyszukiwarki podsumowuje zmiany. W poniedziałek obejmuje czas od piątku od 00:00, w pozostałe dni ostatnie 24 godziny lub czas od poprzedniej wizyty.
- **My threats** pokazuje nieprzeczytane dopasowania w kolejności od najpilniejszych. Jeden wiersz podaje numer CVE, produkt, którego dotyczy, i rodzaj problemu. Dokładny opis zobaczysz po kliknięciu. **Not classified** oznacza, że źródła nie pozwalają ustalić rodzaju problemu. Aby zobaczyć też przeczytane, zmień **Unread** na **All statuses**. Przeczytane są wyszarzone.
- Kolorowe przyciski nad listą działają jak filtry. Możesz włączyć kilka naraz, np. **P0** i **P1** albo **Direct** i **Possible**. **Clear filters** usuwa wszystkie.
- **All vulnerabilities** w widoku Advanced pokazuje także CVE spoza watchlisty. Jeśli nie widzisz szukanego CVE, rozszerz okres, sprawdź status przeczytania i przełącznik **Older CVE IDs** obok **Mark shown as read**.

Kliknij liczbę w **Morning Brief**, aby zobaczyć wpisy z tego podsumowania, również przeczytane. **All** pokazuje cały brief na jednej liście: najpierw CVE od najpilniejszych, potem newsy. Kliknij ten sam przycisk ponownie lub wybierz **← Back**, aby wrócić. **✓ Done** chowa brief do 6:00 następnego dnia. Nowy brief obejmie tylko to, co przyszło później. **Done** nie oznacza CVE jako przeczytanych.

### Okres

Obok nagłówka wybierz ostatnią godzinę, 2, 8 lub 24 godziny, 3 lub 7 dni albo **Custom range** z datą i godziną. Lista obejmuje CVE opublikowane w tym czasie oraz takie, które w tym czasie dotarły do PULSE, jeśli od publikacji minęło najwyżej 7 dni. Starsze CVE wraca po nowym sygnale ataków. Katalogi KEV podają sam dzień, więc taki wpis widać przez cały dzień także w krótkich okresach. CVE z numerem starszym niż zeszłoroczny są domyślnie ukryte, z wyjątkiem P0 i P1 dla Twoich produktów. Pokazuje je przełącznik **Older CVE IDs** obok **Mark shown as read**, w obu widokach. Liczba obok mówi, ilu wpisów dotyczy. **Since my last visit** pokazuje wpisy nowe i zmienione od poprzedniej wizyty. Wizyta kończy się po 30 minutach bez otwartego PULSE.

Okresy krótsze niż doba i **Custom range** nie są zapamiętywane, aby następnego dnia lista nie była niepełna.

### Basic i Advanced

Oba widoki pokazują tę samą kolejkę. Advanced dodaje CVSS, EPSS, sygnały ataków, datę publikacji, dane Defendera na liście, grupy, sortowanie, **Saved views**, **Statistics** i **Export HTML**. W Advanced PULSE zapamiętuje filtry i sortowanie, a **Save view** zapisuje je pod własną nazwą. Basic zawsze zaczyna bez filtrów.

### Wyszukiwanie po pełnym numerze CVE

Wpisz lub wklej pełny identyfikator, np. CVE-2026-137834. Wielkość liter jest dowolna. Wynik obejmuje wszystkie daty, grupy, poziomy istotności i stany przeczytania. Jeśli lokalnie brakuje rekordu, PULSE wysyła identyfikator do publicznego rejestru CVE i zapisuje opublikowany wpis. Po błędzie połączenia naciśnij **Enter**, aby ponowić próbę.

### Jak ocenić dopasowanie?

Kliknij wiersz CVE. **Direct** wskazuje zgodność pola produktu lub identyfikatora CPE z katalogiem. **Possible** obejmuje m.in. dopasowania przy niepełnych danych produktu i własne słowa kluczowe. **Mentioned** oznacza, że w tytule lub opisie znaleziono produkt z katalogu, ale rekord wskazuje inny produkt. PULSE pomija wtedy liczenie urządzeń dla samej wzmianki.

Wzmianki mają w **My threats** osobną sekcję **Mentioned only** pod resztą kolejki. Domyślnie jest zwinięta i zawsze pokazuje liczbę wpisów. Kliknij **Show** albo niebieski przycisk **Mentioned** nad listą. Przykład: luka we wtyczce do WordPressa wspomina WordPressa, ale dotyczy tylko wtyczki. Podobnie wtyczka innego autora z nazwą Twojego produktu, np. „Simple Grafana Panel”, jest wzmianką, a nie dopasowaniem **Direct**. Tak samo PULSE traktuje pakiety innych autorów (np. `autor/nginx-ui`) i narzędzia do produktu („… for Grafana”). Alerty o wzmiankach są domyślnie wyciszone.

W **Settings → Watchlist → Mentioned only** zaznacz **Hide in My threats**, aby ukryć tę sekcję, i kliknij **Save watchlist**. Alerty o wzmiankach włączysz osobno w **Settings → Windows alerts**. Domyślnie są wyciszone, również dla zakładek. Obie opcje dotyczą Twojego profilu. W **All vulnerabilities** nadal znajdziesz te CVE.

**Affected versions** wskazuje podatne wersje, a **Fixed versions** zgłoszone poprawki. Dane pochodzą z oficjalnego rekordu CVE. **Check versions** porównuje proste numery wersji wpisane w watchliście z tymi zakresami. Jeśli brakuje danych, sprawdź komunikat producenta. Samo dopasowanie nie potwierdza podatności instalacji.

**CVSS** określa dotkliwość błędu. **EPSS** szacuje prawdopodobieństwo jego wykorzystania w ciągu 30 dni. W **EPSS history** zobaczysz pomiary z ostatnich 30 dni. Kolumna **Exploitation** pokazuje najmocniejszy sygnał wykorzystania:

| Oznaczenie | Znaczenie |
| --- | --- |
| **CISA KEV** | CISA potwierdziła wykorzystanie luki w atakach |
| **Vendor** | Wykorzystanie potwierdził producent w swoim komunikacie, często kilka dni przed wpisem do KEV |
| **VulnCheck KEV** | Luka jest w katalogu wykorzystywanych podatności VulnCheck (wymaga tokenu, zob. [Konfiguracja](#konfiguracja)) |
| **Exploit code** | Istnieje publiczny moduł Metasploit lub szablon nuclei. To nie dowód ataków, ale atak jest łatwy do przeprowadzenia |

**Attack conditions** tłumaczy wektor CVSS 3.x lub 4.0 na wymagany dostęp, uprawnienia, udział użytkownika i złożoność ataku. **Who is exposed** pokazuje, czy CVSS 4.0 wskazuje szczególne warunki wdrożenia. Opis narażonych konfiguracji znajdziesz w komunikacie producenta. **Not reported** oznacza brak danych. Dostęp sieciowy sam w sobie nie oznacza dostępności z internetu.

**Smart Priority** wybiera pierwszą pasującą regułę.

| Priorytet | Kiedy PULSE go nadaje |
| --- | --- |
| **P0** | Produkt z katalogu i wpis w CISA KEV lub VulnCheck KEV albo wykorzystanie potwierdzone przez producenta |
| **P1** | Pozostałe KEV i potwierdzone wykorzystania, EPSS ≥ 50% lub produkt z katalogu z CVSS ≥ 9 albo z publicznym exploitem |
| **P2** | Inne dopasowanie do watchlisty, CVSS ≥ 9 lub wzrost EPSS o co najmniej 10 punktów procentowych |
| **P3** | Pozostałe wpisy |

W widoku Advanced w **More filters → Review reason** możesz zawęzić listę do jednego powodu, np. **Actively exploited (KEV)**, **Exploited per vendor advisory**, **Exploited per VulnCheck KEV** lub **Public exploit (Metasploit, nuclei)**.

## Statistics

W widoku Advanced wybierz **Statistics** w lewym panelu. W **Time range** wybierz ostatnie 24 godziny, 7 dni, 30 dni lub całą lokalną historię. Po pierwszej wizycie dostępne jest też **Since last visit** dla nowych i zmienionych CVE, w tym wzrostów EPSS o co najmniej 10 punktów procentowych. Domyślny okres to 30 dni. Przeglądarka zapamiętuje wybór niezależnie od filtrów dashboardu.

Kliknij nazwę, pasek lub liczbę, aby zobaczyć CVE składające się na wynik, również przeczytane i ze starszymi identyfikatorami. **Top products** i pozostałe zestawienia publikacji używają daty publikacji. **KEV additions** uwzględnia datę dodania do KEV (znany jest dzień UTC, bez godziny), a **Tracked cases** datę ostatniej aktywności w sprawie.

Listę możesz przeszukiwać, filtrować i eksportować. **← Statistics** otwiera ponownie wykresy. **← Back** przywraca widok i filtry sprzed wyboru statystyki.

### Lead time: o ile PULSE jest szybszy

Sekcja **Lead time** na początku **Statistics** pokazuje, o ile wcześniej PULSE dowiedział się o CVE niż inne kanały. PULSE zapisuje moment, w którym po raz pierwszy zobaczył każde CVE w każdym źródle, oraz pierwszy sygnał o wykorzystaniu luki.

- **Earlier than NVD**: o ile wcześniej CVE pojawiło się w PULSE (np. z CVE List lub od producenta) niż w NVD, z którego korzysta wiele narzędzi.
- **Not in NVD yet**: CVE, które PULSE już ma, a NVD jeszcze nie. Wiek takich wpisów to dolna granica wyprzedzenia.
- **Exploitation (vendor or VulnCheck) before CISA KEV**: o ile wcześniej producent lub VulnCheck potwierdził wykorzystanie luki, niż CISA dodała ją do KEV. **Exploited per vendor or VulnCheck, not in KEV yet** pokazuje luki, na które KEV jeszcze nie zareagował.
- **Earlier than Microsoft Defender / SOCRadar / CERT Polska**: porównanie z czasami, które sami wpiszecie. W oknie **Case** danego CVE wybierz kanał w **Also reported by**, podaj czas i kliknij **Add**. Wynik dodatni oznacza, że PULSE był szybszy.
- **From publication to PULSE**: ile czasu mija od publikacji CVE do jego pojawienia się w PULSE.
- **First source to report**: które źródło najczęściej dostarcza informację jako pierwsze.

Każdy wiersz pokazuje medianę i liczbę CVE. Po kliknięciu wiersza zobaczysz listę CVE. Liczą się tylko CVE opublikowane po rozpoczęciu śledzenia. Wpisy z pierwszej synchronizacji źródła i dane sprzed aktualizacji są pomijane, bo PULSE nie wie, kiedy naprawdę się pojawiły. Pierwsze wyniki zobaczysz po kilku godzinach pracy PULSE, a sensowne mediany po kilku dniach.

## Watchlista i progi

**Settings → Watchlist** decyduje, co widzisz w **My threats**. Progi powiadomień, także dla grup, ustawiasz tylko w **Settings → Windows alerts** ([opis](#o-jakich-podatnościach-powiadamiać)). Do filtrowania wyników według grupy służy **Group** w widoku Advanced.

1. Wyszukaj program, np. **PHP**.
2. W kolumnie **My threats** wybierz próg, np. **CVSS ≥ 8.0**. Wpisy bez oceny nie spełnią tego progu. **Auto** pokazuje wszystkie.
3. W **Installed versions** możesz wpisać wersje oddzielone przecinkami.
4. Kliknij **Save watchlist**. PULSE zapisze ustawienia dla bieżącego konta albo dla lokalnej instalacji, jeżeli konta są wyłączone.

Odznaczenie programu ukrywa go w **My threats** i wyłącza jego alerty. To samo CVE może nadal pasować do innego programu. Reguły **My threats** ustawione dla grup w starszej wersji nadal działają. Watchlist pokazuje je u góry z przyciskiem **Remove**.

**Extra words for My threats** to dodatkowe słowa, np. nazwa producenta spoza katalogu. PULSE pokaże też CVE, które je zawierają. Te słowa nie wysyłają alertów. Słowa do alertów o newsach wpisujesz osobno w **Windows alerts**.

### Defender Inventory

Import CSV działa we wszystkich grupach. PULSE rozpoznaje nazwy z przykładowego katalogu, a kolejne dopisujesz w `config/defender.local.json`:

```
{
  "products": {"nazwa_z_defendera": "Nazwa z katalogu"},
  "vendors": {"producent:nazwa_z_defendera": "Nazwa z katalogu"}
}
```

## Import CSV z Microsoft Defender

1. W Advanced Hunting wyeksportuj do CSV wynik poniższego zapytania. Po jednym wierszu przypada na każdą wersję produktu.

```
DeviceTvmSoftwareInventory
| summarize Devices = dcount(DeviceId) by SoftwareVendor, SoftwareName, SoftwareVersion
```

2. Opcjonalnie wyeksportuj podsumowanie z tego samego zakresu urządzeń. Łączna liczba urządzeń na produkt pomaga ograniczyć podwójne liczenie. Sam plik zbiorczy zawiera listę wersji i liczebność dla całego produktu.

```
DeviceTvmSoftwareInventory
| summarize Devices = dcount(DeviceId), Versions = make_set(SoftwareVersion),
    VersionCount = dcount(SoftwareVersion) by SoftwareVendor, SoftwareName
```

3. Zapisz zmiany watchlisty. Wybierz **Settings → Watchlist → Import Defender CSV**, zaznacz jeden lub oba pliki UTF-8, sprawdź podgląd i kliknij **Import inventory**. Import zastępuje poprzedni zestaw Defendera i wersje dopasowanych produktów. Ręczne wpisy dla pozostałych produktów pozostają w profilu.
4. W widoku Advanced sprawdź status pod tytułem CVE. Najedź na niego, aby zobaczyć datę importu. Po rozwinięciu wpisu PULSE uzupełnia ocenę o dostępne zakresy z publicznego rekordu CVE. W panelu zobaczysz szczegóły dla każdego dopasowanego produktu.

| Status Defendera | Jak go czytać |
| --- | --- |
| **Potentially affected** | Wersja mieści się w podanym zakresie. Sprawdź jeszcze platformę, edycję i konfigurację. |
| **Outside range** | Wszystkie porównane wersje są poza wskazanymi zakresami liczbowymi. |
| **Mentioned only** | Wzmianka w tekście o innym produkcie. Bez oszacowania liczby urządzeń. |
| **Unknown** | Dostępne dane nie wystarczają do oceny wszystkich wersji. |
| **In range · Device count unknown** | Co najmniej jedna wersja mieści się w zakresie, ale brakuje danych do ustalenia liczby urządzeń. |
| **No matching inventory** | W zapisanym imporcie brakuje pasującej pozycji. Sprawdź nazwę produktu i zasięg inwentarza. |

**Przykład.** Jeśli dwie wersje mieszczą się w zakresie i występują na 8 i 6 urządzeniach, PULSE może pokazać **8–14**. Dolna granica zakłada, że wszystkie urządzenia z drugiej grupy występują też w pierwszej. Górna zakłada osobne instalacje na różnych urządzeniach.

**Aktualność danych.** PULSE korzysta z ostatniego importu także po ponownym uruchomieniu. Automatyczne odświeżanie publicznych źródeł co 5 minut działa niezależnie od inwentarza. Aby uwzględnić aktualizacje oprogramowania, wczytaj świeży eksport. Przy rozbieżnych listach wersji w dwóch plikach użyj samego CSV z kolumną SoftwareVersion albo ponownie wyeksportuj oba zestawy.

Wartości dcount są szacunkowe. Jeżeli urządzenia mogą się powtarzać, PULSE pokazuje przedział od największej liczby dla pojedynczej wersji do sumy ograniczonej dostępną liczbą urządzeń produktu. Wynik opiera się na ostatnim ręcznym imporcie. PULSE zapisuje lokalnie dopasowane wersje i liczby w profilu.

## Powiadomienia Windows

Poniższe opcje systemowe dotyczą pracy bez kont. Po włączeniu kont korzystaj z **Private alerts → Save & enable alerts** w zalogowanej karcie.

Wybierz **Settings → Windows alerts → Test banner**, a później **Save & enable alerts**. Powiadomienia sprawdza serwer PULSE po każdym pobraniu danych, także przy zamkniętej karcie przeglądarki. Wystarczy otwarte okno konsoli albo działający kontener. W wariancie Docker banery pokazuje przeglądarka jako powiadomienia systemowe, dopóki karta PULSE jest otwarta, także w tle (zob. [Docker w WSL](#działanie-w-tle-docker-w-wsl)). Kliknięcie powiadomienia otwiera CVE w PULSE. Jeśli PULSE jest wybraną kartą w oknie przeglądarki, także zasłoniętym lub zminimalizowanym, to okno wyjdzie na wierzch i pokaże alert. Jeśli PULSE jest schowany za inną kartą, otworzy się nowa karta, a stara zamknie się, o ile przeglądarka na to pozwoli. Karta z niezapisanymi zmianami zostaje bez zmian. Wpis z Centrum powiadomień zawsze otwiera się w nowej karcie. Ten sam wpis wraca w alercie dopiero wtedy, gdy zmieni się jego ocena, poprawka lub sygnał wykorzystania. Pierwsze włączenie i zapis watchlisty ustalają punkt odniesienia, więc starsze wpisy nie wywołują serii powiadomień.

Przy widocznym banerze Windows usłyszysz krótki dwuton. Gdy kilka banerów pojawia się jednocześnie, sygnał towarzyszy pierwszemu.

W powiadomieniu o pojedynczej podatności kliknij **Open PULSE**, aby od razu otworzyć rozwinięte CVE z nagłówka banera. Widok obejmuje również starsze i przeczytane wpisy. Kliknięcie nie zmienia statusu przeczytania. Wybierz **← My threats**, aby wrócić do kolejki.

Gdy baner zniknie, naciśnij **Win + N** w Windows 11. W Centrum powiadomień znajdziesz wpisy **PULSE Security Desk** z krótkim opisem i odnośnikiem do CVE. Aby otworzyć szczegóły, pozostaw uruchomiony serwer PULSE. Windows może usuwać starsze wpisy. Jeśli widzisz tylko baner, sprawdź ustawienia powiadomień Windows dla PULSE. Zapis korzysta z lokalnego Windows PowerShell i rejestruje nazwę aplikacji w profilu użytkownika.

### O jakich podatnościach powiadamiać?

W **Settings → Windows alerts** ustawisz próg na trzech poziomach:

1. **All software**: ogólny próg, np. **P0 + P1** (domyślny) albo **CVSS ≥ 7**.
2. **Groups**: osobny próg dla grupy, np. **P0 only** dla Desktop albo **Off**.
3. **Software**: wyszukaj program i ustaw mu własny próg. Na liście widać programy, które już go mają.

Reguła programu ma pierwszeństwo przed grupą, a grupa przed **All software**. Gdy program należy do kilku grup z regułami, liczy się ostatnio zmieniona. Zaznacz **Also when my software is only mentioned**, jeśli chcesz alertów także o wzmiankach. Kliknij **Save preferences**. Nowe progi dotyczą kolejnych zmian, a nie wpisów, które już są w PULSE. O zmianach w zakładkach PULSE powiadamia niezależnie od progu, chyba że program ma **Off**. **Off** dla grupy lub programu wycisza też pilne newsy o nim. **All software → Off** dotyczy tylko CVE.

Banery uwzględniają bezpośrednie dopasowania, aktualizacje zakładek i opcjonalnie wzmianki. Wyciszenie wzmianek obejmuje też zakładki. Domyślne **P0 + P1** obejmuje KEV (CISA i VulnCheck), wykorzystanie potwierdzone przez producenta, publiczny exploit (Metasploit, nuclei, GitHub PoC zgłoszony przez cve.now), CVSS ≥ 9 lub EPSS ≥ 50%. Kilka zmian może trafić do jednego banera. Nagłówek banera podaje powód, np. **CISA KEV**, **EXPLOITED · VENDOR**, **VULNCHECK KEV** lub **PUBLIC EXPLOIT**.

### Powiadomienia na telefon (ntfy)

PULSE może dodatkowo wysyłać te same alerty do aplikacji [ntfy](https://ntfy.sh) na telefonie. Zainstaluj ntfy, zasubskrybuj temat o trudnej do odgadnięcia nazwie i ustaw `PULSE_NTFY_URL` na jego adres, np. `https://ntfy.sh/pulse-soc-<losowy-ciąg>`. Treść alertu (CVE, produkt, powód) trafia wtedy do serwera ntfy, więc dla danych wewnętrznych lepszy jest firmowy serwer ntfy lub temat z tokenem (`PULSE_NTFY_TOKEN`). Działa w obu wariantach uruchomienia.

### Personalizacja News

Wybierz **Windows alerts** lub **Private alerts** na koncie. Zaznacz **News alerts**. PULSE sprawdza tytuły i opisy wiadomości z ostatnich 48 godzin. Ustawienia dotyczą powiadomień w Twoim profilu. Pełny przegląd artykułów znajdziesz w zakładce News.

- **Default** zachowuje wcześniejsze zasady. Obejmuje polskie incydenty i wycieki opisane przez Sekuraka, CERT Polska lub Niebezpiecznik oraz pilne newsy o produktach z watchlisty.
- **Custom** pozwala ustawić każdy kanał osobno. CERT Polska ma osobne kanały PL i EN. **Off** wycisza źródło, **Filtered** sprawdza kategorie i frazy, a **All articles** wybiera każdy artykuł z danego źródła.
- **Categories** i **Keywords** działają łącznie. Wystarczy jedna kategoria lub jedna fraza. Oddzielaj frazy przecinkami. PULSE pomija wielkość liter i szuka całych słów. Kategoria ataków na polskie firmy opiera się na słowach występujących w artykule.
- **Exclude** ma pierwszeństwo, również przy **All articles**. Możesz wpisać np. webinar, szkolenie, oferta pracy.

**Przykład.** Ustaw dla CERT Polska PL opcję **All articles**, a dla Sekuraka i Niebezpiecznika **Filtered**. Zaznacz **Data breach** i **Security incident**. Wpisz w Keywords nazwy firm, które chcesz obserwować. Pozostałe źródła ustaw na **Off**.

Kliknij **Save & enable alerts** lub **Save preferences**. Nowe reguły dotyczą kolejnych wiadomości. Wyłączenie samego **News alerts** i zapisanie preferencji pozostawia aktywne alerty CVE. **Turn off all alerts** wyłącza oba rodzaje powiadomień. Pojedynczą publikację otworzysz przez **Open article**, a listę ze zbiorczego powiadomienia przez **View all**.

## Co zrobić po przeczytaniu CVE?

- **Mark as reported** oznacza CVE jako zgłoszone i opcjonalnie zapisuje link do Jira. Wpis trafia do **Reported**. Gdy po zgłoszeniu pojawi się wpis do KEV, exploit, poprawka lub nowa ocena CVSS, zobaczysz **Changed after report** z powodem. Po uzupełnieniu zgłoszenia kliknij **Ticket updated**. Przy sprawach z linkiem zapisanym przed wersją 2.21 porównanie działa po ponownym zapisaniu w **Edit report**.
- **Find in Jira** pokazuje zgłoszenia z Twoich projektów, w których występuje numer CVE. **Link to this CVE** podpina wybrane zgłoszenie i oznacza CVE jako zgłoszone.
- **Create Jira ticket** przygotowuje zgłoszenie z tytułem i opisem. Najpierw pokazuje istniejące zgłoszenia z tym CVE. Sprawdź treść, wybierz projekt i typ, a potem kliknij **Create ticket**. Dopiero wtedy zgłoszenie trafia do Jira, a CVE do **Reported**. Obie funkcje wymagają [połączenia z Jira](#połączenie-z-jira).
- **Mark read** usuwa wpis z kolejki. **Undo** cofa oznaczenie, także po **Mark shown as read**, które obejmuje bieżącą stronę. Później wybierz status **Read**, otwórz wpis i kliknij **Mark unread**. Wpis wraca jako nieprzeczytany tylko po istotnej zmianie: nowej ocenie CVSS, nowej poprawce, wpisie do KEV, potwierdzeniu wykorzystania lub pojawieniu się exploita. Sama zmiana opisu go nie przywraca. Oznaczenie wpisu jako przeczytanego nie zamyka sprawy.
- **Bookmark** zapisuje CVE lub artykuł w **Bookmarks**. W **Case** ustawisz status i dodasz lokalną notatkę. W sekcji **Lead time** zobaczysz, kiedy PULSE pierwszy raz zobaczył CVE. Możesz tam też dopisać, kiedy to samo CVE dotarło z Defendera, SOCRadar lub CERT Polska.
- **Draft in Outlook** otwiera polski szkic bez adresatów w domyślnej aplikacji pocztowej. **Draft for Teams** pokazuje to samo podsumowanie do skopiowania. Jeśli skonfigurowano kanał Teams (zob. [Konfiguracja](#konfiguracja)), pojawi się też przycisk wysyłki na kanał. Przed przekazaniem wiadomości sprawdź opis, wersje i link do źródła.

## News

Tu znajdziesz informacje o incydentach, wyciekach i phishingu, także bez numeru CVE. Najwyżej trafiają artykuły Sekuraka, CERT Polska i Niebezpiecznika, a następnie pozostałe źródła. W każdej grupie najnowsze wpisy są na górze. Kliknij artykuł, aby zobaczyć streszczenie i odnośnik. W widoku Advanced przyciski nad listą filtrują źródła, możesz wybrać kilka. Wybierzesz tam też temat.

**Mark all as read** w **All vulnerabilities** dotyczy tylko CVE. Newsy mają oddzielny status przeczytania.

## Źródła danych

PULSE sprawdza źródła co 5 minut. Niektóre odpytuje rzadziej, bo zmieniają się wolniej albo mają limity zapytań. Stan każdego źródła zobaczysz po kliknięciu **Sources** w lewym dolnym rogu. Źródła z błędem są na górze listy.

| Źródło | Co daje | Jak często |
| --- | --- | --- |
| **CVE List** (CVE Program) | Każde nowe CVE kilkanaście minut po publikacji, z produktami, wersjami i oceną od producenta | co 5 min |
| **MSRC**, **Palo Alto PSIRT**, **Fortinet PSIRT**, **Broadcom VMware** | Komunikaty producentów, często przed nadaniem numeru CVE w NVD, z informacją o wykorzystaniu | co 5 min, pełne odczytanie co godzinę |
| **Cisco PSIRT**, **Jenkins**, **Grafana**, **Elastic**, **Ivanti** | Komunikaty z kanałów RSS opisanych w `advisories.json` | co 5 min, pełne odczytanie co godzinę |
| **CISA KEV** | Luki wykorzystywane w atakach według CISA | co 5 min |
| **VulnCheck KEV** | Luki wykorzystywane w atakach, zwykle szybciej niż CISA KEV (wymaga tokenu) | co 30 min |
| **Exploit code** | Nowe moduły Metasploit i szablony nuclei | co godzinę |
| **CVE.now** | Sygnały „wymaga uwagi”, np. pierwszy publiczny exploit na GitHubie, oraz nowe CVE | co 5 min |
| **NVD** | Oceny CVSS, identyfikatory CPE i CWE dodawane przez NIST | co 2 godziny, z kluczem API co 30 min |
| **FIRST EPSS** | Prawdopodobieństwo wykorzystania w ciągu 30 dni | co 6 godzin |
| **Newsy** | Sekurak, CERT Polska (PL i EN), Niebezpiecznik, Zaufana Trzecia Strona, BleepingComputer, The Hacker News, SecurityWeek, Dark Reading, Security Affairs, Microsoft Security, Google Threat Intelligence, Unit 42, Cisco Talos | co 5 min |

### Komunikaty producentów

- **Zimbra Security Advisories** podaje wersje Zimbra Collaboration z poprawkami, także dla dołączonych komponentów, np. NGINX. PULSE sprawdza biuletyn co godzinę.

- **MSRC** (Microsoft Security Update Guide): CVE Microsoftu i CVE Chromium naprawione w Edge, z oceną, listą produktów i CPE.
- **Palo Alto PSIRT**: komunikaty PAN-OS, GlobalProtect, Cortex XDR i innych produktów.
- **Fortinet PSIRT**: komunikaty FortiOS, FortiClient, FortiAP, FortiSwitch i innych produktów, z zaleceniami aktualizacji.
- **Broadcom VMware**: komunikaty VMSA dla ESX/ESXi, vCenter, Workstation i Cloud Foundation.
- **Cisco PSIRT**, **Jenkins** (rdzeń i wtyczki), **Grafana**, **Elastic** (Elasticsearch, Kibana) i **Ivanti**.

Gdy producent napisze, że luka jest już wykorzystywana, wpis dostaje oznaczenie **Vendor · exploited** i jest traktowany jak CISA KEV. Dane producenta uzupełniają CVE List i NVD: produkty i CPE są łączone, opis zostaje. Komunikaty są odczytywane ponownie co godzinę, bo producenci często dopisują informację o wykorzystaniu później.

**Własne kanały.** Aby obserwować kolejnego producenta, który publikuje komunikaty w RSS lub Atom, dopisz wpis w `config/advisories.local.json` (adres `url`, nazwę `vendor`, opcjonalnie `"page": true`, gdy numery CVE są tylko na stronie komunikatu) i uruchom PULSE ponownie. Format i opis pól znajdziesz w `advisories.json`. Tego pliku nie edytuj, bo zastępuje go aktualizacja. GitLab, Atlassian i Zabbix nie mają kanału, który da się czytać bez przeglądarki. Ich CVE przychodzą jednak przez **CVE List** zaraz po publikacji, bo każdy z nich sam nadaje numery CVE.

### Exploity i VulnCheck KEV

- **Exploit code** (bez konta): moduły **Metasploit** i szablony **nuclei** z ich publicznych repozytoriów na GitHubie. Gdy dla CVE pojawi się nowy moduł lub szablon, wpis dostaje oznaczenie **Exploit code**, a w szczegółach link do kodu. Produkt z katalogu z publicznym exploitem ma priorytet **P1** i baner **Urgent only**, nawet przy średnim CVSS. Pierwsze pobranie jest punktem wyjścia: istniejące moduły są oznaczone, ale nie wywołują alertów.
- **VulnCheck KEV** (wymaga darmowego konta VulnCheck): wpis jest traktowany jak CISA KEV. Bez tokenu źródło jest wyłączone i nie pojawia się w **Sources**. Przed użyciem w firmie sprawdź warunki licencji VulnCheck.

### CVE.now

[cve.now](https://cve.now) zbiera dane o CVE z wielu źródeł i oznacza wpisy, które **wymagają uwagi**, np. *First public exploit on GitHub Dec 17*. PULSE czyta jego listę zmian co 5 minut, bez konta:

- **Sygnał uwagi** jest widoczny w szczegółach CVE jako linia **cve.now · …**.
- **Exploit na GitHubie:** PULSE pobiera nazwę repozytorium i dodaje je jako **Exploit code: GitHub PoC unverified** z linkiem. Taki wpis jest traktowany jak inny publiczny exploit, więc produkt z katalogu dostaje P1 i baner **PUBLIC EXPLOIT**. Repozytoriów nikt nie weryfikuje: część to fałszywki albo pułapki z malware. Nie uruchamiaj ich poza izolowanym labem.
- **Resurfaced** oznacza powrót starszego CVE na listę. Pod tytułem zobaczysz źródło i datę sygnału, np. CISA KEV, VulnCheck KEV lub informację o publicznym kodzie. Data publikacji CVE pozostaje bez zmian.
- Tytuły, opisy, oceny i produkty nadal pochodzą z CVE List, NVD i komunikatów producentów. CVE.now ich nie nadpisuje.
- Bez klucza lista zmian sięga 3 dni wstecz. Jeśli PULSE był wyłączony dłużej, część sygnałów z przerwy przepadnie. Darmowy klucz (`PULSE_CVENOW_KEY`) wydłuża to do 30 dni.
- Licencja cve.now pozwala na bezpłatne użycie wewnętrzne przez zespół bezpieczeństwa, z podaniem źródła. Komercyjne użycie lub dalsza dystrybucja danych wymagają płatnego planu.

Przykład: CVE-2026-20961 (Microsoft Entra Connect, opublikowane 8 grudnia) dostało publiczny exploit na GitHubie 17 grudnia. Przed 2.12 PULSE miał to CVE, ale bez sygnału exploita, i ukrywał je, bo data publikacji wypadała poza wybrany okres.

## Konfiguracja

Przy **START.cmd** ustawienia dopisuje się w `START.cmd` jako linie `set "NAZWA=wartość"`, przed linią uruchamiającą PULSE. W wariancie Docker wpisuje się je w pliku `.env` jako `NAZWA=wartość` (wzór w `.env.example`) i uruchamia `docker compose up -d`. Wszystkie są opcjonalne.

| Zmienna | Do czego służy |
| --- | --- |
| `PULSE_NVD_API_KEY` | Darmowy klucz API NVD. NVD jest wtedy sprawdzane co 30 minut zamiast co 2 godziny |
| `PULSE_VULNCHECK_TOKEN` | Token API z darmowego konta VulnCheck. Włącza źródło **VulnCheck KEV** |
| `PULSE_CVENOW_KEY` | Darmowy klucz API cve.now. Wydłuża zasięg listy zmian z 3 do 30 dni i podnosi limity zapytań |
| `PULSE_TEAMS_WORKFLOW_URL` | Adres przepływu Power Automate typu „When a Teams webhook request is received”, który publikuje wiadomość na kanale. Akceptowane są tylko adresy w domenach `*.environment.api.powerplatform.com` i `*.logic.azure.com` |
| `PULSE_TEAMS_DESTINATION` | Nazwa kanału pokazywana na przycisku wysyłki, np. `SOC Alerts`. Bez niej przycisk się nie pojawi |
| `PULSE_NTFY_URL` | Adres tematu ntfy (`https://…`) do powiadomień na telefon |
| `PULSE_NTFY_TOKEN` | Token dostępu do tematu ntfy, jeśli serwer go wymaga |
| `PULSE_GITHUB_REPO` | Repozytorium wydań w formacie `właściciel/nazwa`. Pusta wartość w `config/github.json` wyłącza sprawdzanie |
| `PULSE_GITHUB_TOKEN` | Token odczytu dla prywatnego repozytorium wydań |
| `PULSE_DATA` | Folder na bazy, logi i `config`. Domyślnie bazy i logi są w folderze `data`, a `config` w folderze PULSE. W kontenerze wszystko jest w `/data` |

Pliki w folderze PULSE:

- `catalog.example.json`: przykładowe produkty, grupy, aliasy i mapowanie CPE. Aktualizacja zastępuje ten plik.
- `config/catalog.local.json`: katalog firmowy w tym samym formacie. Po zmianie uruchom PULSE ponownie. Aktualizacja go nie zmienia.
- `config/defender.local.json`: firmowe nazwy produktów z Defendera.
- `config/github.json`: opcjonalnie inne repozytorium wydań, `{"repo":"właściciel/nazwa"}`. Wartość `""` wyłącza sprawdzanie.
- `release.json`: numer wydania i sumy SHA-256 plików programu.
- `advisories.json`: kanały RSS producentów z wydania.
- `config/advisories.local.json`: własne kanały RSS. Aktualizacja przenosi tu wpisy dodane wcześniej w `advisories.json`.
- `data/pulse.sqlite`: lokalna baza (pobrane wpisy, sprawy, ustawienia alertów, historia Lead time). Tworzy się sama.
- `data/ui_state.sqlite`: przeczytane wpisy, watchlista i ustawienia widoku. Tworzy się sama.
- `data/jira.env`: Twoje połączenie z Jira, zob. [Połączenie z Jira](#połączenie-z-jira).
- `config/jira.local.json`: opcjonalnie wspólny adres i projekty Jira, bez tokenów.
- `data/logs/pulse.log`: log serwera (do 5 plików po 5 MB).
- `Dockerfile`, `compose.yaml`, `.env.example`: pliki wariantu Docker w WSL.

PULSE działa pod adresem `http://127.0.0.1:8765` i przyjmuje połączenia tylko z tego komputera.

### Połączenie z Jira

Działa z Jira Cloud (`https://twoja-firma.atlassian.net`). Każda osoba używa własnego konta i tokenu.

1. Otwórz stronę `https://id.atlassian.com/manage-profile/security/api-tokens`, zaloguj się i kliknij **Create API token** (bez zakresów). Skopiuj token.
2. W PULSE wybierz **Settings → Jira connection**.
3. Wklej linki do tablic projektów albo same klucze, np. `ABC, XYZ`. Podaj adres e-mail konta Atlassian i token.
4. Kliknij **Test and save**. PULSE sprawdzi logowanie i dostęp do projektów, a dopiero potem zapisze ustawienia.

Ustawienia są w pliku `data/jira.env`, a przy włączonych kontach w folderze profilu danej osoby. W Windows token jest zaszyfrowany dla Twojego konta Windows i na innym komputerze trzeba go podać ponownie. W Linuksie i Dockerze plik może czytać tylko użytkownik, na którym działa PULSE. Strona PULSE nigdy nie dostaje zapisanego tokenu. **Disconnect** usuwa go z PULSE. Sam token unieważnisz na stronie Atlassian. Nie przekazuj nikomu pliku `jira.env`.

Aby zespół nie wpisywał adresu i projektów, umieść w folderze `config` plik `jira.local.json`: `{"url":"https://twoja-firma.atlassian.net","projects":["ABC","XYZ"]}`. Nie wpisuj tam tokenów.

Jeśli Jira nie potwierdzi utworzenia zgłoszenia, PULSE blokuje kolejną próbę do czasu, aż sprawdzisz Jira i zaznaczysz to w formularzu.

### Dostęp do sieci

Jeśli firmowy proxy lub firewall ogranicza ruch, PULSE potrzebuje połączeń HTTPS do tych hostów:

- **CVE, exploity i KEV:** cveawg.mitre.org, `raw.githubusercontent.com`, `services.nvd.nist.gov`, `epss.empiricalsecurity.com`, `cve.now`, `api.vulncheck.com` (tylko z tokenem)
- **Producenci:** wiki.zimbra.com, `api.msrc.microsoft.com`, `security.paloaltonetworks.com`, `filestore.fortinet.com`, `support.broadcom.com`, `sec.cloudapps.cisco.com`, `www.jenkins.io`, `grafana.com`, `discuss.elastic.co`, `www.ivanti.com`
- **Newsy:** `sekurak.pl`, `cert.pl`, `niebezpiecznik.pl`, `zaufanatrzeciastrona.pl`, `www.bleepingcomputer.com`, `feeds.feedburner.com`, `www.securityweek.com`, `www.darkreading.com`, `securityaffairs.com`, `www.microsoft.com`, `cloudblog.withgoogle.com`, `unit42.paloaltonetworks.com`, `blog.talosintelligence.com`
- **Aktualizacje:** `api.github.com`, `release-assets.githubusercontent.com`
- **Jira (opcjonalnie):** `twoja-firma.atlassian.net`
- **Teams i ntfy (opcjonalnie):** hosty z `PULSE_TEAMS_WORKFLOW_URL` i `PULSE_NTFY_URL`
- **Docker (tylko przy budowie obrazu):** `registry-1.docker.io` (obraz Pythona)

Niedostępny host wyłącza tylko jedno źródło. Pozostałe działają dalej, a **Sources** pokaże, które źródło nie odpowiada.

## Dane i prywatność

- **Na tym komputerze, w `pulse.sqlite`:** pobrane wpisy, sprawy (status, notatki, linki Jira, zakładki), ustawienia banerów, historia Lead time.
- **Na tym komputerze, w `ui_state.sqlite`:** przeczytane wpisy, watchlista, wybrany okres, stan Morning Brief i inne preferencje widoku.
- Przy włączonych kontach plik accounts.sqlite przechowuje dane logowania. Właściciel korzysta z dotychczasowych baz, a prywatne ustawienia, sprawy i oznaczenia kolejnych użytkowników trafiają do pliku private.sqlite w ich katalogu profilu.
- **Gdzie leżą te pliki:** w podfolderze `data` folderu PULSE, w wariancie Docker w wolumenie `pulse-data` w WSL. Usunięcie folderu lub wolumenu (`docker compose down -v`) kasuje dane.
- **Katalog firmowy:** w folderze `config`, tylko na tym komputerze. Nie dodawaj go do repozytorium.
- **Wysyłane na zewnątrz:** tylko zapytania do źródeł z listy powyżej i do GitHuba o nowe wydanie. Przy otwieraniu szczegółów PULSE pobiera publiczny rekord CVE z GitHuba (`raw.githubusercontent.com`), wysyłając sam identyfikator CVE. Zapytania do cve.now też zawierają tylko identyfikatory CVE i znacznik czasu. Nazwy produktów, wersje i notatki nie opuszczają komputera, chyba że sam wyślesz wiadomość na kanał Teams albo włączysz ntfy (wtedy treść alertu trafia do serwera ntfy). Do Jira trafia numer wyszukiwanego CVE, a przy tworzeniu zgłoszenia treść formularza, którą zatwierdzisz.

Nie wpisuj poufnych danych w notatkach. Katalog produktów, baza i raporty są przeznaczone do użytku wewnętrznego. **Export HTML** zapisuje raport z aktualnie wybranych wyników. Przed przekazaniem raportu sprawdź szczegóły CVE, ponieważ mogą zawierać wersje i liczby urządzeń z importu Defendera.

## Rozwiązywanie problemów

- **Komunikat „Databases are split”.** Część baz leży w folderze `data`, a część w folderze programu, zwykle po ręcznym przenoszeniu. Umieść wszystkie pliki `.sqlite` i folder `profiles` razem.
- **PULSE nie startuje.** Otwórz terminal w rozpakowanym folderze i uruchom `.\START.cmd --check`. Sprawdź, czy masz Pythona 3.11+ i prawo zapisu w folderze. Jeśli firmowe zabezpieczenia blokują uruchomienie, skontaktuj się z IT.
- **Komunikat „Port 8765 is already used”.** Działa już inny PULSE albo inny program. Zamknij okno konsoli starego PULSE (albo zakończ `python.exe` lub `py.exe` w Menedżerze zadań) i uruchom **START.cmd** ponownie.
- **Obok logo widać starszy numer wersji.** Przeglądarce nadal odpowiada poprzedni PULSE. Postępuj jak wyżej.
- **Źródło z błędem w Sources.** Najczęściej blokuje je proxy lub firewall, zob. [Dostęp do sieci](#dostęp-do-sieci). Po błędzie zostają wcześniej pobrane dane.
- **Brak banerów.** Sprawdź **Windows alerts → Test banner**, ustawienia powiadomień Windows i czy okno konsoli PULSE jest otwarte. Banery wymagają modułu tkinter (jest w domyślnej instalacji Pythona).
- **Docker: kontener nie startuje lub nie jest `healthy`.** Sprawdź `docker compose ps` i `docker compose logs --tail 100`. Jeśli `docker` nie działa, uruchom `sudo service docker start` i sprawdź `systemd=true` w `/etc/wsl.conf`.
- **Docker: błąd przy budowie obrazu („toomanyrequests” lub brak połączenia).** Docker Hub ogranicza pobieranie albo blokuje je proxy. Spróbuj później albo użyj firmowego lustra przez `PYTHON_IMAGE`, zob. [Docker w WSL](#działanie-w-tle-docker-w-wsl).
- **Docker: PULSE nie otwiera się w przeglądarce po restarcie komputera.** WSL nie startuje sam: otwórz Ubuntu z menu Start. Jeśli PULSE znika po zamknięciu okna Ubuntu, sprawdź plik `.wslconfig`.
- **Docker: brak banerów.** Karta PULSE musi być otwarta. W **Windows alerts** sprawdź, czy powiadomienia są dozwolone. Jeśli są zablokowane, kliknij ikonę kłódki obok adresu i zezwól na powiadomienia. Sprawdź też, czy Windows nie wycisza powiadomień przeglądarki (Ustawienia → System → Powiadomienia, tryb **Nie przeszkadzać**).
- **Szukane CVE nie jest widoczne.** W **All vulnerabilities** rozszerz okres, ustaw status na wszystkie i zaznacz **Older CVE IDs**.

## Znane ograniczenia

- Każda osoba uruchamia własny PULSE. Przeczytane wpisy i watchlista nie są współdzielone w zespole.
- Przy **START.cmd** PULSE działa tylko, gdy otwarte jest okno konsoli. W obu wariantach dane z czasu wyłączenia komputera są uzupełniane przy kolejnym uruchomieniu, ale banery za ten czas się nie pojawią.
- Banery działają tylko w Windows. W wariancie Docker szkic w Outlooku otwiera się przez link `mailto:` i zależy od domyślnego programu pocztowego.
- W wariancie Docker banery pojawiają się tylko przy otwartej karcie PULSE. Przy zamkniętej karcie użyj ntfy na telefonie.
- Tryb kont jest przeznaczony do pracy lokalnej. Dostęp przez sieć nie jest skonfigurowany.
- Dopasowanie **Possible** opiera się na tekście opisu i bywa mylące. Zawsze potwierdź produkt i wersję w komunikacie producenta.
- Połączenie z API VulnCheck nie było jeszcze sprawdzone na prawdziwym koncie. Po dodaniu tokenu zobacz w **Sources**, czy źródło odpowiada.
- Statystyki **Lead time** potrzebują kilku dni pracy PULSE, zanim mediany będą miarodajne.
