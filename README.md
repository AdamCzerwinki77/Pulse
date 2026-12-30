# PULSE Security Desk

Lokalny panel do monitorowania podatności i incydentów. PULSE łączy publiczne informacje o CVE z własną watchlistą i ostatnim importem CSV z Microsoft Defender. Każdy użytkownik może osobno ustawić, co trafia do kolejki i co wywołuje powiadomienie.

## Pierwsze uruchomienie na Windows

1. Zainstaluj Python 3.11 lub nowszy i pobierz całe repozytorium.
2. W katalogu głównym otwórz PowerShell i sprawdź środowisko poleceniem `./PULSE/START.cmd --check`.
3. Uruchom [START.cmd](PULSE/START.cmd). Pozostaw okno konsoli otwarte i przejdź do [PULSE na tym komputerze](http://127.0.0.1:8765/).

Repozytorium zawiera przykładowy katalog. [Konfigurację firmową i aktualizacje](PULSE/README.md) opisuje instrukcja. Użytkownicy instalują gotowy `PULSE-<wersja>.zip` z zakładki Releases.

## Codzienna praca

- **Morning Brief** podsumowuje ostatnie zmiany. W poniedziałek obejmuje również weekend.
- **My Threats** uwzględnia reguły produktów i grup. **All Vulnerabilities** pozwala przejrzeć również wyciszone wpisy.
- **Breaking News** zbiera informacje o incydentach. Własne słowa kluczowe i wykluczenia pomagają ograniczyć alerty.
- **Exposure assessment** pokazuje dostępne zakresy wersji i szacunki z importu. Dopasowanie produktu wymaga potwierdzenia ekspozycji.

## Prywatność

Katalog firmowy przechowuj w `PULSE/config/`, który Git pomija. Przechowuj bazy SQLite, eksporty Defendera, profile, kopie zapasowe i klucze poza historią Git. Przykładowe nazwy zmiennych zawiera [szablon konfiguracji](PULSE/.env.example). Przed wysłaniem zmian przejrzyj także katalog produktów, materiały graficzne i treść dokumentacji.

## Dokumentacja

| Plik | Zastosowanie |
|---|---|
| [Instrukcja użytkownika](PULSE/README.md) | Konfiguracja, źródła, alerty, konta i import danych |
| [PULSE.md](PULSE.md) | Decyzje projektowe, architektura i scenariusze odbioru |
| [AGENTS.md](AGENTS.md) | Podział pracy i recenzja zmian |
| [CHANGELOG.md](CHANGELOG.md) | Zmiany w wydaniach |
| [TASKS.md](TASKS.md) | Zadania i wyniki weryfikacji |

## Wydanie nowej wersji

1. Ustaw numer w `pulse.py`, `index.html`, `START.cmd`, `UPDATE.cmd`, `compose.yaml` i `PULSE/README.md`. Dopisz zmiany do [CHANGELOG.md](CHANGELOG.md).
2. Uruchom `python tools/render_readme.py`, `python -m unittest discover tests` i `python tools/build_release.py`. Na Windows uruchom też `python tests/edge219.py`.
3. Po akceptacji opublikuj na GitHubie wydanie z tagiem `v<wersja>`, plikiem `dist/PULSE-<wersja>.zip` i opisem z changelogu. Od tej chwili PULSE u użytkowników pokaże aktualizację.
