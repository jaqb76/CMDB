# Podpis Windows przed publikacją

Przed scaleniem uruchom poniższy skrypt z uprawnieniami administratora repozytorium.
Skrypt utworzy brakujące środowisko windows-signing i dopuści tylko gałąź main.
Jeśli środowisko już istnieje, sprawdzi jego reguły bez ich zmiany.
Chroń main i wymagaj przeglądu zmian workflow i skryptów.
Środowisko windows-test zostaw bez sekretów. Używaj tylko jednorazowych runnerów GitHub.

Na zaufanym Windows w PowerShell 7 z zalogowanym GitHub CLI (gh auth login)
uruchom z kopii tej gałęzi w katalogu głównym:

    ./scripts/setup-windows-signing.ps1

Skrypt tworzy nowy certyfikat na trzy lata. Poprzedni klucz niewyeksportowalny
nie nadaje się do przeniesienia do CI. Klucz zostaje w CurrentUser/My oraz
w zaszyfrowanym PFX w sekretach środowiska wraz z osobnym hasłem. Każdy kod
dopuszczony do tego środowiska może uzyskać klucz. Zabezpiecz komputer i kopię
zapasową klucza. Nie dodawaj klucza ani PFX do Git. Po częściowym błędzie
sprawdź sekrety przed ponowną konfiguracją.

Rozprowadź tylko Nexassert-CodeSigning.cer po niezależnym porównaniu SHA256
z wynikiem skryptu. Na zarządzanych komputerach skonfiguruj zaufanie przez GPO
(Local Machine, Trusted Root Certification Authorities i Trusted Publishers).
Sprawdź polityki WDAC osobno. Przed wygaśnięciem zaplanuj wymianę certyfikatu
i dystrybucję zaufania przed zmianą sekretów i zmiennej NEXASSERT_SHA256.

PR używa jednorazowego certyfikatu. Nie instaluj go na stacjach.
Przy kolejnym wydaniu Windows na main brak konfiguracji blokuje wydanie.
Sprawdź w logu dwa wpisy Verified i na komputerze pilotażowym wynik Valid
dla obu plików przez Get-AuthenticodeSignature. Wcześniejsze wydania pozostają
bez zmian. Podpis manifestu Ed25519 nadal jest wymagany.