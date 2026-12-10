"""Raporty wysyłane cyklicznie poczta.

Trzy rodzaje, bo trzy różne pytania:

* **podatności** - co wymaga łatania i jak pilnie,
* **sprzęt** - co w ogóle mamy i w jakim stanie,
* **gwarancje** - czemu kończy się wsparcie.

Wykresy są rysowane paskami z HTML i CSS, a nie obrazkami ani biblioteka
JavaScript. Powód jest prozaiczny: klienty poczty nie uruchamiają skryptów,
większość wycina SVG, a obrazek trzeba by dołączać jako załącznik i liczyć
na to, że odbiorca zgodzi się go wyświetlić. Pasek zbudowany z komórki tabeli
z tłem renderuje się wszędzie - w Outlooku, Gmailu i w przeglądarce.
"""
from __future__ import annotations

import logging
from collections import Counter
from datetime import date, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import ZRODLO_AGENT, Asset, InventorySnapshot, Tenant, utcnow
from . import cve

log = logging.getLogger(__name__)

RODZAJE = {
    "podatnosci": "Podatności",
    "sprzet": "Inwentaryzacja sprzętu",
    "gwarancje": "Gwarancje i wsparcie",
    "wykorzystanie": "Wykorzystanie zasobów",
    "aktualizacje": "Brakujące aktualizacje",
    "uslugi": "Dostępność usług i certyfikaty",
}

CZESTOTLIWOSCI = {
    "dziennie": timedelta(days=1),
    "tygodniowo": timedelta(days=7),
    "miesiecznie": timedelta(days=30),
}

# Ile dni naprzód uznajemy gwarancje za "kończąca się".
HORYZONT_GWARANCJI = 90

# Barwy pasków - te same co w panelu, żeby raport nie wyglądał jak z innego
# programu. Zapisane wprost, bo w poczcie nie ma zmiennych CSS.
BARWY = ["#2f6fd0", "#4a86dd", "#6ea5f0", "#93bdf5", "#b8d4f9"]
BARWA_ALARM = "#a52222"
BARWA_UWAGA = "#8a6100"


def _procent(czesc: int, calosc: int) -> float:
    return round(czesc * 100 / calosc, 1) if calosc else 0.0


def wykres(pozycje: list[tuple[str, int]], barwa: str | None = None) -> list[dict]:
    """Dane paska: etykieta, wartość i szerokość w procentach.

    Szerokość liczymy względem NAJWIĘKSZEJ pozycji, a nie sumy - inaczej przy
    kilkunastu kategoriach wszystkie paski byłyby nieczytelnie krótkie.
    """
    if not pozycje:
        return []
    najwieksza = max(wartosc for _, wartosc in pozycje) or 1
    suma = sum(wartosc for _, wartosc in pozycje)
    return [
        {
            "etykieta": etykieta,
            "wartosc": wartosc,
            "szerokosc": max(2, round(wartosc * 100 / najwieksza)),
            "udzial": _procent(wartosc, suma),
            "barwa": barwa or BARWY[numer % len(BARWY)],
        }
        for numer, (etykieta, wartosc) in enumerate(pozycje)
    ]


def _maszyny(db: Session, tenant_id: str) -> list[Asset]:
    return db.execute(
        select(Asset).where(
            Asset.tenant_id == tenant_id,
            Asset.is_active.is_(True),
            Asset.lifecycle == "aktywny",
        ).order_by(Asset.hostname)
    ).scalars().all()


def _ostatni_raport(db: Session, asset_id: str) -> dict | None:
    from ..models import AssetCurrentReport
    current = db.get(AssetCurrentReport, asset_id)
    if current is not None:
        return current.payload
    return db.execute(
        select(InventorySnapshot.payload)
        .where(InventorySnapshot.asset_id == asset_id)
        .order_by(InventorySnapshot.collected_at.desc())
        .limit(1)
    ).scalar_one_or_none()


# --- sprzęt -----------------------------------------------------------------

def dane_sprzet(db: Session, tenant_id: str) -> dict:
    maszyny = _maszyny(db, tenant_id)

    systemy = Counter()
    producenci = Counter()
    wersje_agenta = Counter()
    for maszyna in maszyny:
        systemy[maszyna.os_name or maszyna.os_family or "nieznany"] += 1
        producenci[maszyna.manufacturer or "nieznany"] += 1
        wersje_agenta[maszyna.agent_version or "nieznana"] += 1

    prog = utcnow() - timedelta(hours=48)
    # Sprzęt wpisany ręcznie nie ma agenta i nigdy się nie odezwie - liczenie
    # go jako "bez kontaktu" zamieniałoby raport w stałą fałszywą alarmówkę.
    bez_kontaktu = [
        m for m in maszyny
        if m.zrodlo == ZRODLO_AGENT
        and (not m.last_seen or m.last_seen.replace(
            tzinfo=m.last_seen.tzinfo or utcnow().tzinfo) < prog)
    ]

    return {
        "liczba": len(maszyny),
        "wykres_systemy": wykres(systemy.most_common(10)),
        "wykres_producenci": wykres(producenci.most_common(8)),
        "wykres_agenci": wykres(sorted(wersje_agenta.items())),
        "bez_kontaktu": len(bez_kontaktu),
        "bez_opiekuna": sum(1 for m in maszyny if not m.owner_id),
        "maszyny": maszyny[:200],
    }


# --- gwarancje --------------------------------------------------------------

def _kontakty_dostawcow(db: Session, tenant_id: str, maszyny: list) -> list[dict]:
    """Dostawcy maszyn z listy, razem z kanałem zgłoszeń z ich kart słownika."""
    from .scoping import TenantContext
    from . import slowniki

    ctx = TenantContext(tenant_id=tenant_id, tenant_slug="", actor="raport")
    wynik: dict[str, dict] = {}
    for maszyna in maszyny:
        wpis = maszyna.dostawca
        if wpis is None or wpis.id in wynik:
            continue
        wynik[wpis.id] = {
            "nazwa": wpis.wartosc,
            "email": slowniki.wg_roli(db, ctx, "dostawca", wpis, "email_zgloszen"),
            "kanal": slowniki.wg_roli(db, ctx, "dostawca", wpis, "kanal_zgloszen"),
            "telefon": slowniki.wg_roli(db, ctx, "dostawca", wpis, "telefon_wsparcia"),
            "maszyny": [],
        }
    for maszyna in maszyny:
        if maszyna.dostawca is not None:
            wynik[maszyna.dostawca.id]["maszyny"].append(maszyna.hostname)
    return sorted(wynik.values(), key=lambda k: k["nazwa"])



def dane_gwarancje(db: Session, tenant_id: str, horyzont: int = HORYZONT_GWARANCJI) -> dict:
    maszyny = _maszyny(db, tenant_id)
    dzisiaj = date.today()
    granica = dzisiaj + timedelta(days=horyzont)

    po_terminie, koncza_sie, na_gwarancji, bez_danych = [], [], [], []
    for maszyna in maszyny:
        if maszyna.warranty_until is None:
            bez_danych.append(maszyna)
        elif maszyna.warranty_until < dzisiaj:
            po_terminie.append(maszyna)
        elif maszyna.warranty_until <= granica:
            koncza_sie.append(maszyna)
        else:
            na_gwarancji.append(maszyna)

    po_terminie.sort(key=lambda m: m.warranty_until, reverse=True)
    koncza_sie.sort(key=lambda m: m.warranty_until)

    # Do kogo zgłosić kończąca się gwarancje. Pytamy o ROLE, nie o nazwę pola:
    # firma może nazwać je "E-mail serwisu" i przenieść do innej grupy, a raport
    # ma dalej działać. Gdy roli nie pełni żadne pole, mówimy o tym wprost -
    # cicha bezczynność wyglądałaby jak brak dostawców do zawiadomienia.
    kontakty = _kontakty_dostawcow(db, tenant_id, po_terminie + koncza_sie)

    return {
        "horyzont": horyzont,
        "dzisiaj": dzisiaj,
        "po_terminie": po_terminie,
        "koncza_sie": koncza_sie,
        "na_gwarancji": len(na_gwarancji),
        # Brak daty to nie to samo co brak gwarancji - znaczy tylko, że nikt
        # jej nie wpisał. Mieszanie tych dwóch rzeczy dawałoby fałszywy obraz.
        "bez_danych": bez_danych,
        "kontakty": kontakty,
        "wykres": wykres(
            [
                ("po terminie", len(po_terminie)),
                (f"kończy się w {horyzont} dni", len(koncza_sie)),
                ("na gwarancji", len(na_gwarancji)),
                ("brak danych", len(bez_danych)),
            ]
        ),
    }


# --- podatności -------------------------------------------------------------

def dane_podatnosci(db: Session, tenant_id: str) -> dict:
    maszyny = _maszyny(db, tenant_id)

    wiersze = []
    wagi = Counter()
    laczne = Counter()
    for maszyna in maszyny:
        payload = _ostatni_raport(db, maszyna.id)
        if not payload:
            continue
        wynik = cve.dopasuj(db, payload)
        if wynik["status"] != cve.STATUS_OK:
            wiersze.append({"maszyna": maszyna, "nieznane": wynik["detail"], "wynik": None})
            continue

        laczne["do_zrobienia"] += wynik["fixable_count"]
        laczne["bez_poprawki"] += wynik["open_count"]
        laczne["do_podniesienia"] += wynik.get("upgrade_count") or 0
        laczne["powazne"] += wynik["critical_count"]
        for pozycja in wynik["entries"]:
            if pozycja["status"] != "resolved":
                continue
            ocena = pozycja.get("base_score")
            if ocena is None:
                wagi["bez oceny"] += 1
            elif ocena >= 9.0:
                wagi["krytyczne (9+)"] += 1
            elif ocena >= 7.0:
                wagi["wysokie (7-9)"] += 1
            elif ocena >= 4.0:
                wagi["średnie (4-7)"] += 1
            else:
                wagi["niskie (<4)"] += 1

        wiersze.append({"maszyna": maszyna, "nieznane": None, "wynik": wynik})

    kolejnosc = ["krytyczne (9+)", "wysokie (7-9)", "średnie (4-7)", "niskie (<4)", "bez oceny"]
    barwy = {"krytyczne (9+)": BARWA_ALARM, "wysokie (7-9)": BARWA_ALARM,
             "średnie (4-7)": BARWA_UWAGA}

    paski = []
    for numer, nazwa in enumerate(kolejnosc):
        if not wagi.get(nazwa):
            continue
        paski.extend(wykres([(nazwa, wagi[nazwa])], barwy.get(nazwa, BARWY[numer % len(BARWY)])))
    najwieksza = max((p["wartosc"] for p in paski), default=1) or 1
    for pasek in paski:
        pasek["szerokosc"] = max(2, round(pasek["wartosc"] * 100 / najwieksza))

    # Maszyny z największą liczbą rzeczy do zrobienia - od nich zaczyna się prace.
    najgorsze = sorted(
        (w for w in wiersze if w["wynik"]),
        key=lambda w: (-w["wynik"]["critical_count"] - (w["wynik"].get("upgrade_critical_count") or 0),
                       -w["wynik"]["fixable_count"] - (w["wynik"].get("upgrade_count") or 0)),
    )[:15]

    return {
        "liczba_maszyn": len(wiersze),
        "do_zrobienia": laczne["do_zrobienia"],
        "bez_poprawki": laczne["bez_poprawki"],
        "do_podniesienia": laczne["do_podniesienia"],
        "powazne": laczne["powazne"],
        "wykres_wagi": paski,
        "najgorsze": najgorsze,
        "nieznane": [w for w in wiersze if w["nieznane"]],
    }


# --- aktualizacje -----------------------------------------------------------

# Po ilu godzinach indeks pakietów uznajemy za nieświeży. Liczba braków
# odczytana ze starego indeksu może być zaniżona - i wtedy cisza w raporcie
# nie znaczy, że nie ma czego instalować.
INDEKS_NIESWIEZY_GODZIN = 72


def dane_aktualizacje(db: Session, tenant_id: str) -> dict:
    """Co czeka na instalacje - osobno od podatności.

    Podatność i brakująca aktualizacja to dwa różne pytania. Podatność mówi,
    co grozi; aktualizacja mówi, co da się zainstalować dzisiaj. Maszyna może
    nie mieć ani jednego znanego CVE i mieć trzydzieści zaległych poprawek -
    raport o podatnościach jej nie pokaże.
    """
    maszyny = _maszyny(db, tenant_id)

    z_bezpieczenstwem, ze_zwyklymi, aktualne, nieznane = [], [], [], []
    laczne = Counter()
    zrodla = Counter()
    nieswieze = []

    for maszyna in maszyny:
        payload = _ostatni_raport(db, maszyna.id)
        stan = ((payload or {}).get("software") or {}).get("updates_pending")
        if not isinstance(stan, dict):
            # Sprzęt wpisany ręcznie nie ma agenta i nie ma czego raportować -
            # trzymanie go w rubryce "nieznane" zamieniałoby ją w spis wpisów
            # ręcznych zamiast w listę maszyn do sprawdzenia.
            if maszyna.zrodlo == ZRODLO_AGENT:
                nieznane.append({"maszyna": maszyna, "powod": "agent nie przysłał danych"})
            continue

        if stan.get("status") != "ok" or stan.get("count") is None:
            nieznane.append({
                "maszyna": maszyna,
                "powod": stan.get("detail") or "menedżer pakietów nie odpowiedział",
            })
            continue

        ile = int(stan.get("count") or 0)
        bezpieczenstwa = int(stan.get("security_count") or 0)
        zrodla[stan.get("source") or "nieznane"] += 1
        laczne["czekajace"] += ile
        laczne["bezpieczenstwa"] += bezpieczenstwa

        wiek = stan.get("index_age_hours")
        if wiek is not None and wiek > INDEKS_NIESWIEZY_GODZIN:
            nieswieze.append({"maszyna": maszyna, "godziny": round(wiek)})

        wpis = {
            "maszyna": maszyna,
            "czekajace": ile,
            "bezpieczenstwa": bezpieczenstwa,
            "zrodlo": stan.get("source"),
            "sprawdzono": stan.get("checked_at"),
        }
        if bezpieczenstwa:
            z_bezpieczenstwem.append(wpis)
        elif ile:
            ze_zwyklymi.append(wpis)
        else:
            aktualne.append(wpis)

    # Kolejność pracy: najpierw poprawki bezpieczeństwa, dopiero potem objętość.
    z_bezpieczenstwem.sort(key=lambda w: (-w["bezpieczenstwa"], -w["czekajace"]))
    ze_zwyklymi.sort(key=lambda w: -w["czekajace"])

    return {
        "zbadanych": len(z_bezpieczenstwem) + len(ze_zwyklymi) + len(aktualne),
        "czekajace": laczne["czekajace"],
        "bezpieczenstwa": laczne["bezpieczenstwa"],
        "z_bezpieczenstwem": z_bezpieczenstwem,
        "ze_zwyklymi": ze_zwyklymi[:40],
        "aktualne": len(aktualne),
        "nieznane": nieznane,
        "nieswieze": sorted(nieswieze, key=lambda w: -w["godziny"]),
        "prog_indeksu": INDEKS_NIESWIEZY_GODZIN,
        "wykres": wykres([
            ("czekają poprawki bezpieczeństwa", len(z_bezpieczenstwem)),
            ("czekają zwykłe aktualizacje", len(ze_zwyklymi)),
            ("nic nie czeka", len(aktualne)),
            ("stan nieznany", len(nieznane)),
        ]),
        "wykres_zrodla": wykres(zrodla.most_common(8)),
    }


def dane_wykorzystanie(db: Session, tenant_id: str) -> dict:
    """Zestawienia "pierwsza dziesiątka" - od czego zacząć."""
    from . import zestawienia

    return zestawienia.zbierz(db, _maszyny(db, tenant_id), _ostatni_raport)


# --- usługi i certyfikaty ---------------------------------------------------

def dane_uslugi(db: Session, tenant_id: str) -> dict:
    """Stan monitorowanych usług i ważność ich certyfikatów.

    Powiadomienia idą w chwili zmiany stanu i trafiają do dyżurnego. Ten
    raport odpowiada na inne pytanie - "jak nam się to wiodło przez ostatni
    okres" - i idzie do kogoś, kto nie siedzi przy alarmach. Stąd procent
    dostępności zamiast pojedynczych zdarzeń.
    """
    from . import monitoring

    cele = monitoring.cele_firmy(db, tenant_id, tylko_aktywne=True)
    dzisiaj = utcnow()

    niedostepne = [c for c in cele if c.stan_dostepnosci == "awaria"]
    # Cele, o których agent przestał raportować. Osobno od awarii, bo to nie
    # jest awaria usługi - to utrata monitorowania, i naprawia się ją przy
    # agencie. Zamilczenie zliczone jako "dziala" byłoby najgorszym z błędów
    # tego raportu: cisza wyglądałaby jak sprawność.
    milczace = [c for c in cele if monitoring.milczy(c, dzisiaj)]
    # Cel bez czynnej maszyny sprawdzającej nie jest sprawdzany wcale.
    # Osobno od milczących: tam agent przestał gadać, tu nikomu tego nie
    # zlecono - i naprawia się to inaczej.
    osierocone = [(c, monitoring.bez_wykonawcy(c)) for c in cele]
    osierocone = [(c, powod) for c, powod in osierocone if powod]
    wygasle, koncza_sie, niezaufane = [], [], []
    for cel in cele:
        dni = monitoring.dni_do_konca(cel, dzisiaj)
        if cel.weryfikuj_lancuch and cel.cert_zaufany is False:
            niezaufane.append((cel, dni))
        if dni is None:
            continue
        if dni < 0:
            wygasle.append((cel, dni))
        elif dni <= cel.prog_ostrzezenia_dni:
            koncza_sie.append((cel, dni))

    wygasle.sort(key=lambda para: para[1])
    koncza_sie.sort(key=lambda para: para[1])

    # Dostępność liczymy z historii pomiarów, a nie ze stanu "teraz":
    # usługa, która wstała minutę przed wysłaniem raportu, nie była dostępna
    # przez cały tydzień i raport nie może tego zamiatać pod dywan.
    dostepnosci = [
        {"cel": cel, "okno": monitoring.dostepnosc(db, cel.id, tenant_id, 168)}
        for cel in cele
    ]
    zmierzone = [d for d in dostepnosci if d["okno"]["procent"] is not None]
    najgorsze = sorted(zmierzone, key=lambda d: d["okno"]["procent"])[:10]
    srednia = (round(sum(d["okno"]["procent"] for d in zmierzone) / len(zmierzone), 2)
               if zmierzone else None)

    return {
        "cele": cele,
        "liczba": len(cele),
        "niedostepne": niedostepne,
        "milczace": milczace,
        "osierocone": osierocone,
        "wygasle": wygasle,
        "koncza_sie": koncza_sie,
        "niezaufane": niezaufane,
        "najgorsze": najgorsze,
        "srednia_dostepnosc": srednia,
        # Cel bez pomiarów to nie jest cel sprawny - to cel, którego nikt
        # jeszcze nie zmierzył. Liczymy go osobno, żeby nie zawyżał średniej.
        "bez_pomiarow": len(dostepnosci) - len(zmierzone),
        "wykres_stanow": wykres([
            ("działa", sum(1 for c in cele if c.stan == "ok")),
            ("ostrzeżenie", sum(1 for c in cele if c.stan == "ostrzezenie")),
            ("awaria", sum(1 for c in cele if c.stan == "awaria")),
            ("nieznany", sum(1 for c in cele if c.stan == "nieznany")),
        ]),
    }


BUDOWNICZOWIE = {
    "podatnosci": dane_podatnosci,
    "sprzet": dane_sprzet,
    "gwarancje": dane_gwarancje,
    "wykorzystanie": dane_wykorzystanie,
    "aktualizacje": dane_aktualizacje,
    "uslugi": dane_uslugi,
}


def zbuduj(db: Session, tenant: Tenant, rodzaj: str, wybor_kolumn=None) -> dict:
    """Dane raportu wraz z nagłówkiem wspólnym dla wszystkich rodzajów.

    Tabela szczegółowa jest wspólna dla wszystkich rodzajów - różni je to,
    co jest nad nią: kafelki i wykresy. Dzięki temu wybór kolumn działa
    wszędzie tak samo i nie trzeba go definiować osobno dla każdego raportu.
    """
    from . import kolumny as katalog

    budowniczy = BUDOWNICZOWIE.get(rodzaj)
    if budowniczy is None:
        raise ValueError(f"nieznany rodzaj raportu: {rodzaj}")

    wybrane = katalog.wybrane(wybor_kolumn)
    return {
        "rodzaj": rodzaj,
        "tytul": RODZAJE[rodzaj],
        "firma": tenant.name,
        "wygenerowano": utcnow(),
        "dane": budowniczy(db, tenant.id),
        "kolumny": wybrane,
        "wiersze": katalog.tabela(
            db, _maszyny(db, tenant.id), wybrane, _ostatni_raport, tenant.id
        ),
    }


def nalezy_wyslac(definicja, teraz=None) -> bool:
    """Czy nadszedł czas na kolejną wysyłkę tego raportu.

    Raport nigdy niewysłany idzie od razu - inaczej po dodaniu definicji
    trzeba by czekać cały okres, nie wiedząc, czy cokolwiek działa.
    """
    if not definicja.aktywny:
        return False
    if definicja.ostatnia_wysylka is None:
        return True
    from ..models import as_utc

    odstep = CZESTOTLIWOSCI.get(definicja.czestotliwosc, CZESTOTLIWOSCI["tygodniowo"])
    return (teraz or utcnow()) - as_utc(definicja.ostatnia_wysylka) >= odstep


def adresaci(definicja, raport: dict | None = None) -> list[str]:
    """Adresy rozbierane z pola tekstowego - przecinek, średnik albo nowa linia.

    Raport gwarancyjny może dodatkowo iść do dostawców, których dotyczy: adres
    bierzemy z pola pełniącego role ``email_zgloszen``. Włącza się to jawnie
    przy definicji raportu, bo wysyłka na zewnątrz firmy nie może być
    niespodzianka.
    """
    surowe = (definicja.adresaci or "").replace(";", ",").replace("\n", ",")
    lista = [a.strip() for a in surowe.split(",") if a.strip() and "@" in a]
    if raport and getattr(definicja, "do_dostawcow", False):
        for kontakt in raport.get("dane", {}).get("kontakty", []):
            if kontakt["email"] and kontakt["email"] not in lista:
                lista.append(kontakt["email"])
    return lista


# --- renderowanie i wysyłka -------------------------------------------------

def renderuj(raport: dict) -> tuple[str, str]:
    """Zwraca (HTML, tekst). Obie wersje idą w tej samej wiadomości."""
    from ..api.ui import templates

    html = templates.get_template("raport.html").render(raport=raport)
    return html, wersja_tekstowa(raport)


def wersja_tekstowa(raport: dict) -> str:
    """Skrót raportu bez znaczników.

    Nie jest ozdoba: część klientów i filtrów antyspamowych ocenia wiadomość
    bez alternatywy tekstowej jako podejrzana.
    """
    d = raport["dane"]
    linie = [
        raport["tytul"],
        f"{raport['firma']} - stan na {raport['wygenerowano'].strftime('%Y-%m-%d %H:%M')} UTC",
        "",
    ]
    if raport["rodzaj"] == "podatnosci":
        linie += [
            f"Poważne (CVSS >= 7) z gotową poprawką: {d['powazne']}",
            f"Wszystkie do zrobienia: {d['do_zrobienia']}",
            f"Znane, bez dostępnej poprawki: {d['bez_poprawki']}",
            f"Poprawka tylko w nowszym wydaniu systemu: {d.get('do_podniesienia', 0)}",
            "",
            "Maszyny wymagające uwagi:",
        ]
        linie += [
            f"  {w['maszyna'].hostname}: {w['wynik']['critical_count']} poważnych, "
            f"{w['wynik']['fixable_count']} do zrobienia"
            for w in d["najgorsze"]
        ] or ["  brak"]
    elif raport["rodzaj"] == "sprzet":
        linie += [
            f"Maszyn w ewidencji: {d['liczba']}",
            f"Bez kontaktu ponad 48 h: {d['bez_kontaktu']}",
            f"Bez przypisanego opiekuna: {d['bez_opiekuna']}",
            "",
            "System operacyjny:",
        ]
        linie += [f"  {p['etykieta']}: {p['wartosc']}" for p in d["wykres_systemy"]]
    elif raport["rodzaj"] == "gwarancje":
        linie += [
            f"Gwarancja już wygasła: {len(d['po_terminie'])}",
            f"Kończy się w {d['horyzont']} dni: {len(d['koncza_sie'])}",
            f"Objętych wsparciem: {d['na_gwarancji']}",
            f"Bez wpisanej daty: {len(d['bez_danych'])}",
            "",
            "Kończy się wkrótce:",
        ]
        linie += [
            f"  {m.hostname} ({m.model or 'brak modelu'}): {m.warranty_until}"
            for m in d["koncza_sie"]
        ] or ["  brak"]

    elif raport["rodzaj"] == "wykorzystanie":
        linie += [f"Zbadanych maszyn: {d['zbadanych']}", ""]
        for klucz, tytul in (
            ("pamiec", "Największe zajęcie pamięci"),
            ("dyski", "Najpełniejsze dyski"),
            ("procesor", "Największe obciążenie procesora"),
            ("podatnosci", "Najwięcej podatności do zrobienia"),
            ("aktualizacje", "Najwięcej brakujących aktualizacji"),
            ("restarty", "Najdłużej bez ponownego uruchomienia"),
            ("administratorzy", "Najwięcej kont administratorów"),
        ):
            pozycje = d.get(klucz) or []
            if not pozycje:
                continue
            linie.append(f"{tytul}:")
            linie += [
                f"  {p['maszyna'].hostname}: {p['wartosc']} {p['jednostka']}"
                for p in pozycje
            ]
            linie.append("")

    elif raport["rodzaj"] == "uslugi":
        linie += [
            f"Monitorowanych usług: {d['liczba']}",
            f"Niedostępnych teraz: {len(d['niedostepne'])}",
            f"Bez raportów agenta: {len(d['milczace'])}",
            f"Bez maszyny sprawdzającej: {len(d['osierocone'])}",
            f"Certyfikatów po terminie: {len(d['wygasle'])}",
            f"Certyfikatów kończących się wkrótce: {len(d['koncza_sie'])}",
            ("Średnia dostępność (7 dni): "
             + (f"{d['srednia_dostepnosc']}%" if d["srednia_dostepnosc"] is not None
                else "brak pomiarów")),
            "",
            "Nie odpowiadają:",
        ]
        linie += [
            f"  {c.nazwa} ({c.host}:{c.port}): {c.ostatni_blad or 'brak odpowiedzi'}"
            for c in d["niedostepne"]
        ] or ["  brak"]
        linie += ["", "Certyfikaty wymagające uwagi:"]
        linie += [
            f"  {c.nazwa} ({c.host}): "
            + (f"wygasł {abs(dni)} dni temu" if dni < 0 else f"wygasa za {dni} dni")
            for c, dni in d["wygasle"] + d["koncza_sie"]
        ] or ["  brak"]

    linie += ["", "Raport wygenerowany automatycznie przez CMDB."]
    return "\n".join(linie)


def wyslij_raport(db: Session, definicja) -> None:
    """Buduje i wysyła jeden raport. Wynik zapisuje przy definicji.

    Błąd nie jest przemilczany ani rzucany dalej: trafia do definicji, żeby
    administrator zobaczył w panelu, że wysyłka się nie udaje. Wyjątek
    przerwałby cały przebieg i pozostałe raporty też by nie poszły.
    """
    from ..models import Tenant
    from . import poczta

    tenant = db.get(Tenant, definicja.tenant_id)
    if tenant is None:
        return

    try:
        # Raport budujemy przed ustaleniem odbiorców: przy wysyłce do dostawców
        # ich adresy są w jego danych, a nie w definicji.
        raport = zbuduj(db, tenant, definicja.rodzaj, definicja.kolumny)
        odbiorcy = adresaci(definicja, raport)
        if not odbiorcy:
            raise poczta.BladPoczty("brak poprawnych adresów")

        html, tekst = renderuj(raport)
        temat = f"[CMDB] {raport['tytul']} - {tenant.name}"
        poczta.wyslij(db, tenant.id, odbiorcy, temat, html, tekst)
        definicja.ostatni_status = "ok"
        definicja.ostatni_blad = None
    except Exception as exc:  # celowo szeroko - żaden raport nie może zatrzymać reszty
        log.error("raport %s (%s) nie został wysłany: %s", definicja.nazwa, tenant.slug, exc)
        definicja.ostatni_status = "blad"
        definicja.ostatni_blad = str(exc)[:1000]
    finally:
        definicja.ostatnia_wysylka = utcnow()
        db.commit()


def wyslij_zalegle(db: Session) -> dict:
    """Wysyła wszystkie raporty, których termin minął."""
    from ..models import DefinicjaRaportu

    definicje = db.execute(
        select(DefinicjaRaportu).where(DefinicjaRaportu.aktywny.is_(True))
    ).scalars().all()

    wyslane = pominiete = 0
    for definicja in definicje:
        if not nalezy_wyslac(definicja):
            pominiete += 1
            continue
        wyslij_raport(db, definicja)
        wyslane += 1
    return {"wyslane": wyslane, "pominiete": pominiete}
