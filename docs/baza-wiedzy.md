# Baza wiedzy

Procedury, runbooki incydentów, opisy rozwiązań i dokumentacja architektury —
w układzie znanym z Confluence (przestrzenie, drzewo stron), ale **powiązane
z maszynami z CMDB**. Artykuł wskazuje, których maszyn dotyczy, a pojawia się
sam na karcie każdej pasującej maszyny, w zakładce „Wiedza”.

Moduł zastępuje „Bazę wiedzy” z portalu hubzso. Wymagania i znane problemy
tamtej implementacji opisuje dokument założeń; tutaj — jak są spełnione.
Wygląd uzgodniono na makiecie [`makieta-baza-wiedzy.html`](makieta-baza-wiedzy.html).

```
  przestrzeń „Bazy danych”                karta maszyny db02
  ┌─────────────────────────────┐        ┌──────────────────────────────┐
  │ SQL Server                  │        │ … │ Uwagi │ Wiedza (3) │ …   │
  │  └ Runbooki                 │        │ Awaria węzła SQL …           │
  │     └ Awaria węzła SQL …    │ ─────► │   nazwa hosta db0*,          │
  │        dotyczy:             │        │   oprogramowanie SQL Server  │
  │          host  db0*         │        │ Zanik zasilania …            │
  │          oprogr. SQL Server │        │   lokalizacja Serwerownia A  │
  └─────────────────────────────┘        └──────────────────────────────┘
```

## Czego dotyczy artykuł

Są dwa sposoby i **wystarczy jeden**:

| Sposób | Jak pasuje |
|---|---|
| **Systemy** (lista nazw, jak w hubzso) | nazwa równa nazwie hosta albo FQDN maszyny, bez względu na wielkość liter; nazwa spoza CMDB (`system-a`) zostaje etykietą i działa w filtrze listy |
| **Nazwa hosta** | wzorzec z `*` i `?` na hostname albo FQDN: `db0*`, `*.example.local` |
| **System operacyjny** | fragment rodziny, nazwy i wersji systemu: `Windows Server 2019` |
| **Oprogramowanie** | fragment nazwy pakietu z ostatniego raportu agenta: `SQL Server 2019` |
| **Rodzaj sprzętu** | klucz albo etykieta rodzaju: `drukarka` / `Drukarka / skaner` |
| **Lokalizacja** | fragment nazwy lokalizacji ze słownika firmy |
| **Etykieta zasobu** | wzorzec na etykietach zasobu |

Pusty warunek jest pomijany — przy regule „wystarczy jeden” pasowałby do
wszystkiego. Z tego samego powodu nie ma warunków przeczących („nie pasuje”)
i nie da się zapisać warunku złożonego z samych `*`. Znaki `%` i `_` wpisane
w wartość są traktowane dosłownie.

Dopasowanie liczy się **przy odczycie**, więc nowa maszyna pasuje od
pierwszego raportu, bez zadania w tle. Całe dopasowanie to **jedno zapytanie
SQL**, a warunki są w nim danymi (kolumna `dotyczy`), nie sklejanym tekstem
zapytania. Z tej samej logiki korzystają:

* zakładka „Wiedza” na karcie maszyny (z powodem dopasowania),
* licznik przy nazwie na liście zasobów — jedno zapytanie dla całej listy,
* panel „Dotyczy” na stronie artykułu,
* licznik pasujących maszyn w edytorze, przed zapisem,
* trasa „nazwy → linki” (niżej).

Artykuł nigdy nie dopasuje maszyny z innej firmy: warunek `tenant_id` jest
w każdym złączeniu.

## Treść

Markdown renderowany przez serwer z **wyłączonym surowym HTML** — znacznik
wpisany w treść, tytuł czy tag zawsze wychodzi jako tekst, a odnośniki
`javascript:` są odrzucane. Rozszerzenia:

```
:::uwaga Zanim zaczniesz
Przełączenie ręczne tylko wtedy, gdy automatyczne nie zadziałało.
:::

Test-NetConnection {hostname} -Port 5022
```

* panele `info`, `uwaga`, `stop`, `ok` — tylko na najwyższym poziomie
  dokumentu i poza blokami kodu,
* pola maszyny `{hostname}`, `{fqdn}`, `{ip}`, `{system}`, `{lokalizacja}` —
  artykuł otwarty z karty maszyny (albo z wyborem „Czytaj w kontekście
  maszyny”) podstawia jej dane; podstawienie działa w tekście i w blokach
  kodu, nigdy wewnątrz atrybutów HTML.

### Edytor

Domyślnie **edytor wizualny** (`contenteditable`): treść wygląda jak na
stronie artykułu, pasek ma style akapitu, pogrubienie, listy, kroki, kod,
tabele, panele, pola maszyny i obrazy. Zapis w bazie się nie zmienia — przy
wysyłce formularza edytor zamienia treść na Markdown (`wiedza_wklej.js`,
`doMarkdown`). Jeśli edytor niczego nie zmienił, idzie Markdown wczytany
z bazy bez zmian, więc otwarcie i zapis bez edycji nie tworzą wersji ani nie
przeformatowują starych artykułów. HTML do edycji renderuje serwer
(`renderuj(..., edycja=True)` — pola `{hostname}` zostają tekstem).

Gdy kursor stoi w tabeli, pasek pokazuje przyciski wierszy i kolumn: wstaw
wiersz nad/pod, kolumnę z lewej/prawej, usuń wiersz, kolumnę albo całą
tabelę. Pierwszy wiersz to nagłówek tabeli Markdown — nowy wiersz „nad” nim
trafia pod nagłówek, a samego nagłówka usunąć się nie da. Tab przechodzi do
następnej komórki, w ostatniej dodaje wiersz. Szerokości kolumn nie da się
ustawić ręcznie (tabela Markdown jej nie zapisuje) — na stronie artykułu
tabela zajmuje całą szerokość kolumny treści, a tekst zostaje w 80 znakach.

Wklejanie (`oczysc`) przyjmuje `text/html` ze schowka i przepisuje go na
białą listę znaczników:

* **Word** — listy z akapitów `mso-list` (numerowane i zagnieżdżone),
  nagłówki, tabele; akapity w Courier/Consolas → blok kodu; style, klasy
  `Mso*` i `<o:p>` znikają,
* **Confluence** — panele `confluence-information-macro-*` i
  `data-panel-type` → panele portalu z tytułem, makro kodu → blok kodu
  z językiem (`brush:`), listy zadań → ☑/☐,
* **Excel / TSV** — tabela z pierwszym wierszem jako nagłówkiem, scalone
  komórki rozbite; w komórce Markdown nie ma akapitów ani list, więc ich
  treść jest spłaszczana do jednej linii,
* w bloku kodu i w komórce tabeli wkleja się zawsze sam tekst;
  Ctrl+Shift+V — sam tekst wszędzie.

Obrazy: zrzut wklejony ze schowka, przeciągnięty albo wybrany przyciskiem
*Obraz* jedzie z formularzem w polu `obrazy`, a w treści zostaje
`![opis](kb-obraz:N)`. Serwer sprawdza, że plik jest obrazem (typ zgodny
z początkiem pliku), zapisuje go jako załącznik z nadanym z góry id
i podmienia znacznik na `/wiedza/zalacznik/<id>/podglad` — w tej samej
wersji co zmiana treści. Znacznik bez pliku znika; po błędzie formularza
znaczniki są usuwane z treści z komunikatem „wklej je ponownie”. Obrazów
osadzonych w dokumencie Worda (`file:///…`) strona nie może odczytać —
edytor je liczy i mówi autorowi, a obrazy z obcych serwerów zamienia na
odnośniki (CSP panelu nie pokazuje obrazków spoza portalu).

Inne pliki: przycisk *Plik* na pasku albo *Dodaj plik…* w panelu
„Załączniki”, a także plik przeciągnięty do edytora. W treści zostaje
odnośnik `[nazwa](kb-obraz:N)`, plik jedzie w tym samym polu `obrazy`,
a serwer podmienia znacznik na `/wiedza/zalacznik/<id>` — w Markdown widać
więc zwykły link do załącznika. Typu pliku serwer tu nie sprawdza, bo
załącznik pobiera się zawsze jako plik. Po błędzie formularza z odnośnika
zostaje sam tekst.

**Podgląd** działa w obu trybach: edytor wizualny zamienia treść na
Markdown i pokazuje to, co wyrenderuje serwer — jak na stronie artykułu.

**Pełny ekran** (przycisk na pasku) rozciąga pasek i treść na całe okno,
w obu trybach i w podglądzie. Esc wraca do zwykłego widoku (w oknie
odnośnika czy zapisu najpierw zamyka to okno).

**Zapis** — przycisk na pasku obok podglądu (widoczny zawsze, także na
pełnym ekranie) i drugi pod treścią. Oba otwierają okno z polem „Opis
zmiany” (trafia do historii, nieobowiązkowe); dopiero przycisk w oknie
wysyła formularz. Enter w polu tytułu też otwiera to okno. Gdy brakuje
wymaganego pola, okno się nie otwiera, tylko przeglądarka wskazuje pole.
Bez obsługi `<dialog>` przyciski zapisują od razu, bez opisu zmiany.

Tryb **Markdown** (przełącznik, zapamiętany w przeglądarce) to dawne pole
z przyciskami i podglądem renderowanym przez serwer. Bez JavaScriptu
formularz działa jak dotąd — zwykłe pole Markdown. Wszystko bez bibliotek
z CDN — portal pracuje także w sieciach bez internetu.

## Model danych

| Tabela | Zawartość |
|---|---|
| `wiedza_przestrzenie` | przestrzenie firmy (nazwa unikalna bez względu na wielkość liter) |
| `wiedza_artykuly` | **stan bieżący** w kolumnach z limitami: tytuł 200, streszczenie 500, treść, kategoria (`CHECK`), warunki `dotyczy` (JSONB), właściciel, przegląd, „na dyżur”, numer wersji, soft delete, wektor wyszukiwania (GIN) |
| `wiedza_slownik` + `wiedza_artykuly_slownik` | tagi i systemy; słownik tylko rośnie — usunięcie artykułu nie kasuje podpowiedzi |
| `wiedza_zalaczniki` | metadane plików; pliki na dysku w `CMDB_WIEDZA_DIR/zalaczniki/<artykuł>/` pod nazwą nadaną przez serwer |
| `wiedza_wersje` | historia: `(artykuł, wersja)`, kto, kiedy, operacja, opis zmiany, `zmiany` = `{pole: {old, new}}` tylko dla zmienionych pól, `tresc_przed` |

Kategorie są przejęte z hubzso razem z kodami (`procedures`,
`troubleshooting`, `runbooks`, `architecture`, `monitoring`, `security`,
`deployment`), więc import starych artykułów nie wymaga tłumaczenia.
Środowiska i priorytetu świadomie nie ma.

### Historia

* Zapis bez zmian **nie tworzy wersji** (i nie zmienia daty modyfikacji).
* Zmiana jednego pola tworzy **jedną wersję z tym jednym polem**.
* Przy zmianie treści zapisujemy **raz** tekst sprzed zmiany (`tresc_przed`),
  zamiast pary old/new całej treści. Treść wersji N to `tresc_przed`
  najbliższej późniejszej wersji, która zmieniła treść — jedno zapytanie.
* Przywrócenie treści starej wersji tworzy nową wersję; historii się nie
  nadpisuje.
* Dodanie i usunięcie załącznika, przegląd, przeniesienie do kosza
  i przywrócenie też są wersjami.
* Dwie osoby edytujące naraz: formularz niesie numer wersji, a zapis na
  nieaktualnej wersji dostaje 409 z zachowaną treścią, zamiast nadpisać
  cudze zmiany po cichu.

### Wyszukiwanie

`tsvector` konfiguracji `simple`, liczony przy zapisie z tekstu **bez
polskich znaków i interpunkcji** (tytuł waga A, streszczenie + tagi + systemy
B, treść + notatki C). Bez rozszerzenia `unaccent`, którego założenie wymaga
uprawnień superużytkownika bazy. Zapytanie szuka wszystkich słów jako
początków wyrazów, a wynik ma fragment treści z podświetleniem.

## Uprawnienia

Zapis sprawdza **każda trasa**, nie tylko menu (w hubzso menu chowało moduł,
a trasy przyjmowały zapis od każdego zalogowanego):

| Konto | Odczyt | Zapis |
|---|---|---|
| `admin` firmy, superadmin | tak | tak |
| technik helpdesku w swoich firmach | tak | tak |
| `viewer`, audytor globalny | tak | **403** |

Każdy zapis wymaga tokenu CSRF i trafia do audytu (`wiedza.*`).

## Trasy

| Metoda | Adres | Działanie |
|---|---|---|
| GET | `/wiedza` | start: przestrzenie, przypięte na dyżur, ostatnio zmienione, do przeglądu |
| GET | `/wiedza/artykuly` | lista i wyszukiwanie: `q`, `kategoria`, `przestrzen`, `tag`, `system`, `maszyna` |
| GET/POST | `/wiedza/przestrzenie`, `/wiedza/p/{id}` | przestrzenie, drzewo stron, zmiana, `…/usun` (tylko pusta) |
| GET/POST | `/wiedza/nowy` | nowy artykuł (`?przestrzen=`, `?rodzic=`, `?maszyna=`) |
| GET | `/wiedza/a/{id}` | artykuł (`?maszyna=` — kontekst maszyny) |
| GET/POST | `/wiedza/a/{id}/edycja`, `/wiedza/a/{id}` | edycja i zapis |
| POST | `/wiedza/a/{id}/usun`, `…/przywroc`, `…/przejrzany` | kosz, przywrócenie, potwierdzenie przeglądu |
| GET/POST | `/wiedza/a/{id}/historia`, `…/historia/{n}/przywroc` | historia, porównanie, przywrócenie treści |
| GET | `/wiedza/zalacznik/{z}`, `…/podglad` | pobranie (zawsze jako plik) i podgląd obrazka |
| GET | `/wiedza/kosz` | usunięte artykuły |
| GET | `/wiedza/podpowiedzi?rodzaj=tag\|system&q=` | podpowiedzi (max 15, alfabetycznie) |
| GET | `/wiedza/dopasowanie?pole=&wartosc=&systemy=` | licznik maszyn dla niezapisanych warunków |
| GET/POST | `/wiedza/linki` | **nazwy → linki** |

### Nazwy → linki

Kontrakt z hubzso (`get-system-links`): moduł z listą obiektów wysyła nazwy
z bieżącej strony i dostaje tylko te, przy których warto pokazać ikonę.

```
GET  /wiedza/linki?nazwa=host01.example.local&nazwa=system-a&nazwa=inny
POST /wiedza/linki   {"nazwy": [...]}      (albo {"systems": [...]})

→ {"host01.example.local": "/wiedza/artykuly?system=host01.example.local",
   "system-a": "/wiedza/artykuly?system=system-a"}
```

Nazwa ma artykuł, gdy pasuje do niej maszyna objęta artykułem (systemy albo
warunki) albo gdy jest wprost jednym z systemów artykułu. Jedno zapytanie do
bazy bez względu na liczbę nazw; nazwy wracają w postaci, w jakiej je podano.

## Załączniki

Załączniki dodaje się i usuwa **wyłącznie w edycji artykułu** — strona
artykułu pokazuje tylko ich listę. Panel „Załączniki” formularza edycji ma
przy każdym pliku *wstaw link* (i *wstaw obraz* dla obrazków) oraz pole
*usuń*: zaznaczone załączniki znikają przy zapisie, w tej samej wersji co
zmiana treści (`usun_zalaczniki`). Gdy treść nadal odwołuje się do
usuwanego pliku, edytor pyta przed zapisem.

Limit jednego pliku: `CMDB_WIEDZA_ZALACZNIK_MB` (domyślnie 16 MB). Zapis
artykułu niesie treść razem z nowymi plikami, więc ma osobny limit całego
żądania: `CMDB_MAX_WIEDZA_BYTES` (64 MB) w aplikacji i `client_max_body_size
64m` w nginx — wyłącznie pod `/wiedza/nowy` i `/wiedza/a/<id>`
(`deploy/nginx/*.conf`). Pobranie idzie zawsze jako plik
(`application/octet-stream`), a podgląd tylko dla obrazków, których początek
pliku zgadza się z typem.

Usunięcie załącznika kasuje wiersz, dopisuje wersję i **po zatwierdzeniu
transakcji** kasuje plik z dysku — w odwrotnej kolejności nieudany zapis
zostawiłby wiersz bez pliku.

Katalog `CMDB_WIEDZA_DIR` (w Dockerze wolumen `wiedza:/app/wiedza`) wchodzi do
kopii zapasowej obok zrzutu bazy, tak jak załączniki helpdesku.

## Ustawienia

| Zmienna | Domyślnie | Znaczenie |
|---|---|---|
| `CMDB_WIEDZA_DIR` | `./wiedza` | katalog załączników artykułów (w Dockerze `/app/wiedza`, wolumen `wiedza`) |
| `CMDB_WIEDZA_ZALACZNIK_MB` | `16` | największy dopuszczalny załącznik |
| `CMDB_MAX_WIEDZA_BYTES` | `67108864` | największy zapis artykułu razem z nowymi plikami (64 MB) |

## Kryteria akceptacji z hubzso

| Kryterium | Test w `server/tests/test_wiedza.py` |
|---|---|
| Utworzony artykuł ma wszystkie pola | `test_kryterium_utworzony_artykul_ma_wszystkie_pola` |
| Edycja bez zmian nie dodaje wersji; jedno pole = jedna wersja | `test_kryterium_edycja_bez_zmian_nie_dodaje_wersji_a_jedno_pole_dodaje_jedna` |
| Usunięty załącznik znika z dysku i metadanych, historia to odnotowuje | `test_kryterium_usuniety_zalacznik_znika_z_dysku_i_metadanych` |
| Tag z `<script>` wyświetla się jako tekst | `test_kryterium_tag_ze_skryptem_wyswietla_sie_jako_tekst` |
| Bez roli redakcyjnej 403 na zapis | `test_kryterium_bez_prawa_zapisu_dostaje_403` |
| Nazwy → linki jednym zapytaniem | `test_kryterium_linki_dla_listy_nazw_jednym_zapytaniem` |

## Poza pierwszą wersją

* import artykułów z hubzso i z Confluence,
* artykuły dotyczące maszyny w panelu zgłoszenia helpdesku,
* komentarze i ocena „pomógł / nieaktualny”,
* warunki po relacjach (wszystkie VM na hoście X).
