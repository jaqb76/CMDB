"""Statyczna kontrola skryptów PowerShell osadzonych w kolektorze Windows.

Te testy działają na każdym systemie - nie uruchamiają PowerShella, tylko
czytają kod. Dzięki temu błąd składniowy widoczny wyłącznie na Windows
wychodzi już na Linuksie w CI.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

WINDOWS_COLLECTOR = Path(__file__).resolve().parent.parent / "cmdb_agent" / "collectors" / "windows.py"


def powershell_literals() -> list[tuple[int, str]]:
    """Wyciąga skrypty przekazywane do run_powershell.

    Bierzemy wyłącznie argumenty wywołań run_powershell, a nie dowolne
    wieloliniowe napisy - inaczej do zestawu trafia docstring modułu,
    który o PowerShellu tylko opowiada.
    """
    tree = ast.parse(WINDOWS_COLLECTOR.read_text(encoding="utf-8"))
    found: list[tuple[int, str]] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        target = node.func
        name = target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", "")
        if name != "run_powershell" or not node.args:
            continue

        argument = node.args[0]
        if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
            found.append((argument.lineno, argument.value))
        elif isinstance(argument, ast.JoinedStr):
            # f-string: składamy same części literalne, pola formatowania
            # nie wpływają na składnie potoków
            tekst = "".join(
                part.value for part in argument.values
                if isinstance(part, ast.Constant) and isinstance(part.value, str)
            )
            found.append((argument.lineno, tekst))
    return found


def test_scripts_are_found():
    """Gdyby zmienił się sposób osadzania skryptów, pozostałe testy cicho by
    przestały cokolwiek sprawdzać."""
    assert len(powershell_literals()) >= 8


@pytest.mark.parametrize("lineno,script", powershell_literals())
def test_no_line_starts_with_pipe(lineno: int, script: str):
    """W Windows PowerShell 5.1 nowa linia kończy instrukcje, więc potok NIE
    może zaczynać linii - kończy się to błędem "An empty pipe element is not
    allowed". PowerShell 7 to toleruje, 5.1 nie, a to on jest na każdym
    Windows. Ten błąd wyłączył kiedyś cztery kolektory naraz.
    """
    for offset, line in enumerate(script.split("\n")):
        stripped = line.strip()
        assert not stripped.startswith("|"), (
            f"skrypt z linii {lineno}, wiersz {offset + 1}: potok zaczyna linie "
            f"({stripped[:60]!r}) - przenieś '|' na koniec poprzedniej linii"
        )


@pytest.mark.parametrize("lineno,script", powershell_literals())
def test_pipelines_are_balanced(lineno: int, script: str):
    """Linia kończąca się potokiem musi mieć kontynuacje."""
    lines = [ln.strip() for ln in script.split("\n")]
    for offset, line in enumerate(lines):
        if line.endswith("|"):
            reszta = [ln for ln in lines[offset + 1:] if ln]
            assert reszta, (
                f"skrypt z linii {lineno}, wiersz {offset + 1}: potok na końcu "
                "skryptu, brak kontynuacji"
            )


@pytest.mark.parametrize("lineno,script", powershell_literals())
def test_scripts_emit_json(lineno: int, script: str):
    """Każdy skrypt musi zwrócić JSON - inaczej parser dostanie tekst."""
    assert "ConvertTo-Json" in script, f"skrypt z linii {lineno} nie zwraca JSON"


def test_win32_product_is_never_queried():
    """Win32_Product uruchamia reconfigure każdego pakietu MSI - potrafi trwać
    minutami, zasypuje dziennik zdarzeń i realnie uszkadza instalacje.
    Listę programów czytamy z kluczy rejestru Uninstall.

    Sprawdzamy treść skryptów, a nie cały plik - w komentarzach ta nazwa
    występuje celowo, jako ostrzeżenie.
    """
    for lineno, script in powershell_literals():
        assert "Win32_Product" not in script, (
            f"skrypt z linii {lineno} odpytuje Win32_Product"
        )


def test_admin_group_is_resolved_by_sid():
    """Na polskim Windows grupa nazywa się "Administratorzy" - szukanie po
    nazwie "Administrators" zwróciłoby pustą listę, i to po cichu."""
    kod = WINDOWS_COLLECTOR.read_text(encoding="utf-8")
    assert "S-1-5-32-544" in kod
    assert not re.search(r'WinNT://\./Administrators', kod)


# --- historia zbudowanych agentów -------------------------------------------

def _skrypt_budujacy() -> str:
    from pathlib import Path

    return (Path(__file__).resolve().parent.parent / "packaging" / "build-agent.ps1").read_text(
        encoding="utf-8-sig"
    )


def test_build_zapisuje_kopie_z_numerem_wersji():
    """Bez tego każdy build kasował poprzedni i nie dało się wrócić do
    wydanego wcześniej agenta."""
    tresc = _skrypt_budujacy()
    assert "$wersjaZrodel" in tresc
    assert "$zwersjonowane" in tresc
    assert "Copy-Item" in tresc
    assert "if ($Archive)" in tresc


def test_default_build_produces_one_windowed_executable():
    tresc = _skrypt_budujacy()
    assert tresc.count("python -m PyInstaller") == 1
    assert "--windowed" in tresc
    assert "--name cmdb-agent-tray" not in tresc
    assert "--exclude-module tkinter" not in tresc
    assert 'entry_mode = "unified"' in tresc


def test_build_zostawia_takze_nazwy_bez_wersji():
    """Nazwy bez wersji są nośne: ikona w zasobniku szuka agenta po
    "cmdb-agent.exe" obok siebie, instalator kopiuje właśnie tę nazwę do
    Program Files, a skrypt Inno Setup też ją zakłada."""
    tresc = _skrypt_budujacy()
    # Kopiujemy, a nie przenosimy - plik źródłowy ma zostać na miejscu.
    assert "Move-Item" not in tresc
    assert 'Join-Path $OutputDir "cmdb-agent.exe"' in tresc


def test_instalator_i_ikona_uzywaja_stalej_nazwy():
    """Gdyby nazwa instalowanego pliku niosła wersje, ikona w zasobniku
    przestałaby znajdować agenta po każdej aktualizacji."""
    from pathlib import Path

    korzen = Path(__file__).resolve().parent.parent
    instalator = (korzen / "packaging" / "install-agent.ps1").read_text(encoding="utf-8-sig")
    ikona = (korzen / "cmdb_agent" / "gui" / "common.py").read_text(encoding="utf-8")

    assert 'Join-Path $InstallDir "cmdb-agent.exe"' in instalator
    assert '"cmdb-agent.exe"' in ikona


def test_skrypty_windows_z_polskimi_znakami_maja_bom():
    """Windows PowerShell 5.1 czyta plik .ps1 bez BOM w stronie kodowej
    systemu, a nie w UTF-8 - "Rejestruję" wychodzi wtedy jako krzaki.
    Inno Setup traktuje plik .iss tak samo. BOM musi więc zostać w każdym
    skrypcie, który ma polskie znaki."""
    from pathlib import Path

    katalog = Path(__file__).resolve().parent.parent / "packaging"
    pliki = sorted(katalog.glob("*.ps1")) + sorted(katalog.glob("*.iss"))
    assert pliki

    bez_bom = [
        p.name
        for p in pliki
        if not p.read_bytes().isascii() and not p.read_bytes().startswith(b"\xef\xbb\xbf")
    ]
    assert not bez_bom, f"brak BOM UTF-8 w plikach z polskimi znakami: {bez_bom}"
