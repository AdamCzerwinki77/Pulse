# Jak pracujemy nad PULSE

Główna sesja Codex pełni rolę koordynatora. Koordynator odpowiada za spójność całego projektu i jako jedyny zatwierdza wynik pracy agentów. Rozmawiaj po polsku. Kod wydania znajduje się w katalogu PULSE/.

## Początek pracy

Otwórz katalog główny z tym plikiem, a nie sam podkatalog aplikacji. Jeden aktywny czat główny prowadzi pracę. Użytkownik podaje cel w tym czacie, a koordynator dobiera i uruchamia agentów. Nie wymagaj od użytkownika osobnych czatów dla wykonawców.

1. Przeczytaj [PULSE.md](PULSE.md) i [TASKS.md](TASKS.md). Sprawdź bieżące zmiany w repozytorium. Zachowaj pracę użytkownika i pozostałych agentów.
2. Wskaż cel lub decyzję z PULSE.md, którą realizuje zlecenie. Jeśli użytkownik właśnie zmienił założenia, zaktualizuj dokument i sprawdź wpływ na otwarte zadania.
3. Rozbij większe zlecenie na zadania z osobnymi kryteriami odbioru. Zapisz zależności, właścicieli i zakres zapisu w TASKS.md. Drobne, samodzielne poprawki wykonuj bezpośrednio.

## Wznowienie w nowym czacie

- Zacznij od otwartych pozycji w TASKS.md. Porównaj ostatni potwierdzony wynik z plikami na dysku. Sprawdź dostępnych agentów i ustal, czy poprzedni wykonawca nadal zapisuje pliki. Jeżeli własność jest niejasna, kontynuuj tylko prace poza spornym zakresem.
- Uruchom `git status --short --untracked-files=all` i `git rev-parse --verify HEAD`. Bez pierwszego commitu pliki mogą być w całości nieśledzone. Sam pusty `git diff` nie potwierdza braku zmian. Przed edycją zapisz kopię przydzielonych plików poza katalogiem wydania. Do porównań użyj `git diff --no-index -- <kopia> <plik>` (kod 1 oznacza różnice). Gdy HEAD istnieje, sprawdź także `git diff HEAD` oraz nowe pliki.
- Przy przerwaniu lub przekazaniu pracy uzupełnij w TASKS.md stan, ostatni potwierdzony krok, następny krok, blokady, właścicieli plików i niewykonane testy. Nie zakładaj, że kolejny czat zna historię rozmowy. Gdy nie ma otwartych zadań, realizuj bieżące zlecenie użytkownika.

## Delegowanie

Przy pracy obejmującej kilka odrębnych zadań uruchom agentów pomocniczych. Dobierz role do potrzeb.

| Rola | Odpowiedzialność | Wynik |
| --- | --- | --- |
| Analityk | Czyta wymagania i kod, identyfikuje zależności i sprzeczności. Nie edytuje plików. | Propozycja podziału, ryzyka i pytania wymagające decyzji. |
| Wykonawca | Realizuje jedno zadanie w przydzielonych plikach i dodaje odpowiednie testy. | Zmiany, wyniki testów i ograniczenia. |
| Recenzent | Niezależnie porównuje zmiany z PULSE.md i kryteriami odbioru. Nie edytuje plików. | Lista problemów z lokalizacją i sposobem odtworzenia lub potwierdzenie zgodności. |

Każdemu agentowi przekaż identyfikator zadania, odpowiedni fragment PULSE.md, oczekiwany wynik, dozwolone pliki, zależności i sposób weryfikacji. Poleć mu przeczytać te zasady i nie delegować dalej.

Wykonawców dobieraj według tabeli w PULSE.md. Przydziel jednego autora całego index.html i jednego autora pulse.py na czas zadania. Pozostali przekazują im wymagania i przykłady testowe. Przy zmianach dopasowania koordynator porównuje wynik Pythona i JS na tych samych danych z uwzględnieniem progów obu kanałów.

Testuj na danych syntetycznych lub izolowanej kopii. Nie zmieniaj działającej instalacji, autostartu, danych użytkowników ani procesów na porcie 8765 w ramach testów. Zastępuj wysyłkę atrapami. Nie publikuj paczek bez zgody użytkownika.

- Równolegle zlecaj niezależne prace. Dwóch wykonawców nie może jednocześnie zmieniać tego samego pliku. Wspólne interfejsy uzgodnij przed podziałem implementacji.
- Tylko koordynator edytuje AGENTS.md, PULSE.md i TASKS.md. Agent zgłasza potrzebę zmiany założeń wraz z uzasadnieniem.
- Jeśli brakuje istotnej decyzji, wstrzymaj zależną część i kontynuuj pozostałe prace. Propozycje zapisuj oddzielnie od ustaleń.
- Jeśli delegowanie jest niedostępne, wykonaj etapy kolejno i zaznacz brak niezależnej recenzji.

## Odbiór przez koordynatora

1. Przejrzyj łączne zmiany. Porównaj je z celem, zakresem, architekturą i decyzjami w PULSE.md. Sprawdź też współpracę zmienionych elementów.
2. Uruchom odpowiednie testy lub sprawdź kryteria ręcznie. Przy zmianach obejmujących kilka elementów zleć recenzentowi ocenę całości.
3. Zwróć wykryte rozbieżności do poprawy i powtórz sprawdzenie. Jeśli weryfikacji brakuje, zapisz, co pozostało do sprawdzenia.
4. Oznacz zadanie jako gotowe dopiero po spełnieniu kryteriów. W TASKS.md zapisz dowód odbioru, a w PULSE.md zaktualizuj opis budowy, jeśli się zmieniła.
