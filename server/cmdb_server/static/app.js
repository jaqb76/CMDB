// Panel CMDB - minimum JS, bez zewnętrznych bibliotek (CSP: script-src 'self').
(function () {
  "use strict";

  // Zwijane menu aplikacji. Na dużym ekranie wybór jedzie w ciasteczku, bo
  // serwer musi znać go już przy renderowaniu strony - inaczej każde przejście
  // zaczynałoby się od menu zwiniętego i widać by było jego rozwijanie. Na
  // telefonie panel zawsze startuje zamknięty i wysuwa się nad treścią.
  (function () {
    var shell = document.querySelector("[data-sidebar-shell]");
    if (!shell) { return; }

    var body = document.body;
    var toggles = document.querySelectorAll("[data-sidebar-toggle]");
    var closeButtons = document.querySelectorAll("[data-sidebar-close]");
    var mobile = window.matchMedia("(max-width: 760px)");
    var cookieKey = "cmdb_sidebar";

    function zapisanyStan() {
      var wpisy = document.cookie ? document.cookie.split("; ") : [];
      for (var i = 0; i < wpisy.length; i++) {
        var para = wpisy[i].split("=");
        if (para[0] === cookieKey) { return para.slice(1).join("="); }
      }
      return null;
    }

    function savedExpanded() { return zapisanyStan() === "rozwiniete"; }

    function saveExpanded(expanded) {
      document.cookie = cookieKey + "=" + (expanded ? "rozwiniete" : "zwiniete") +
        "; Path=/; Max-Age=31536000; SameSite=Lax";
    }

    function desktopExpanded() { return !body.classList.contains("sidebar-collapsed"); }
    function mobileOpen() { return body.classList.contains("sidebar-mobile-open"); }

    function updateButtons() {
      var expanded = mobile.matches ? mobileOpen() : desktopExpanded();
      toggles.forEach(function (button) {
        button.setAttribute("aria-expanded", expanded ? "true" : "false");
        button.title = expanded ? "Zwiń menu" : "Rozwiń menu";
        button.setAttribute("aria-label", expanded ? "Zwiń menu" : "Rozwiń menu");
        var label = button.querySelector(".nav-label");
        if (label) { label.textContent = expanded ? "Zwiń menu" : "Rozwiń menu"; }
      });
    }

    function closeMobile() {
      body.classList.remove("sidebar-mobile-open");
      updateButtons();
    }

    // Przejście ze starego zapisu w localStorage: przeglądarka, która pamięta
    // rozwinięte menu sprzed zmiany, przepisuje je raz na ciasteczko. Bez tego
    // serwer aż do pierwszego kliknięcia wysyłałby menu zwinięte.
    if (zapisanyStan() === null) {
      var stary = false;
      try { stary = window.localStorage.getItem("cmdb_sidebar_expanded") === "1"; }
      catch (e) { /* Tryb prywatny może blokować localStorage. */ }
      if (stary) {
        saveExpanded(true);
        if (!mobile.matches) { body.classList.remove("sidebar-collapsed"); }
      }
    }

    // Serwer wysłał już stronę w zapamiętanym stanie, więc tutaj wystarczy
    // dopasować opisy przycisków.
    updateButtons();

    toggles.forEach(function (button) {
      button.addEventListener("click", function () {
        // Płynne przejście ma sens tylko wtedy, gdy szerokość zmienia człowiek.
        body.classList.add("menu-animuje");
        if (mobile.matches) {
          body.classList.toggle("sidebar-mobile-open");
        } else {
          body.classList.toggle("sidebar-collapsed");
          saveExpanded(desktopExpanded());
        }
        updateButtons();
      });
    });
    closeButtons.forEach(function (button) {
      button.addEventListener("click", function () {
        body.classList.add("menu-animuje");
        closeMobile();
      });
    });

    // Na telefonie wybór pozycji od razu chowa panel - inaczej wysunięta
    // warstwa wisi nad stroną przez cały czas jej wczytywania.
    document.querySelectorAll(".app-nav-link[href]").forEach(function (link) {
      link.addEventListener("click", function () {
        if (mobile.matches) { closeMobile(); }
      });
    });

    // Po przejściu z widoku mobilnego na desktop nie zostawiamy niewidzialnej
    // warstwy blokującej stronę.
    mobile.addEventListener("change", function () {
      closeMobile();
      if (!mobile.matches) {
        body.classList.toggle("sidebar-collapsed", !savedExpanded());
      }
      updateButtons();
    });

    // Zaznaczenie ustawia już szablon; tutaj zostaje tylko dopisanie
    // aria-current oraz zapasowe wyliczenie dla widoków spoza listy.
    var path = window.location.pathname.replace(/\/$/, "") || "/";
    document.querySelectorAll(".app-nav-link[href]").forEach(function (link) {
      if (link.classList.contains("is-active")) {
        link.setAttribute("aria-current", "page");
        return;
      }
      // Link "#" (przełącznik układu) to przycisk, nie strona - jego adres
      // rozwiązuje się do bieżącej strony i świeciłby zawsze jako aktywny.
      if (link.getAttribute("href").charAt(0) === "#") { return; }
      var href = new URL(link.href, window.location.origin).pathname.replace(/\/$/, "") || "/";
      var exact = link.hasAttribute("data-nav-exact");
      if ((exact && path === href) || (!exact && href !== "/" && (path === href || path.indexOf(href + "/") === 0))) {
        link.classList.add("is-active");
        link.setAttribute("aria-current", "page");
      }
    });

    // Na niskim ekranie aktywna pozycja może leżeć poniżej widocznej części
    // przewijanej listy - pokazujemy ją, żeby było widać, gdzie jesteśmy.
    // Liczymy ręcznie zamiast scrollIntoView: to przewijałoby także cała
    // stronę, a na telefonie menu stoi poza ekranem.
    var lista = document.querySelector(".app-nav");
    var aktywna = lista && lista.querySelector(".app-nav-link.is-active");
    if (aktywna) {
      var dol = aktywna.offsetTop - lista.offsetTop + aktywna.offsetHeight;
      if (dol > lista.clientHeight) { lista.scrollTop = dol - lista.clientHeight + 12; }
    }
  })();

  // Zakładki na karcie maszyny.
  document.querySelectorAll("[data-tabs]").forEach(function (root) {
    var buttons = root.querySelectorAll(".tab-button");
    var panels = root.querySelectorAll(".tab-panel");

    function activate(name) {
      buttons.forEach(function (b) { b.classList.toggle("is-active", b.dataset.tab === name); });
      panels.forEach(function (p) { p.classList.toggle("is-active", p.dataset.panel === name); });
      if (history.replaceState) {
        history.replaceState(null, "", "#" + name);
      }
    }

    buttons.forEach(function (b) {
      b.addEventListener("click", function () { activate(b.dataset.tab); });
    });

    function zHasza() {
      var nazwa = window.location.hash.replace("#", "");
      // Panel bez aktywnego przycisku (np. „Sprzęt” maszyny wirtualnej bez
      // agenta) jest pusty - stary odnośnik z haszem nie powinien go otwierać.
      if (nazwa && root.querySelector('[data-panel="' + CSS.escape(nazwa) + '"]')
          && root.querySelector('.tab-button[data-tab="' + CSS.escape(nazwa) + '"]')) {
        activate(nazwa);
      }
    }
    zHasza();
    // Odnośnik do zakładki z tej samej strony (np. "Wycofaj z użytku"
    // w nagłówku) nie przeładowuje jej - bez tego nasłuchu kliknięcie
    // przewijałoby do ukrytego panelu i wyglądało na zepsute.
    window.addEventListener("hashchange", zHasza);
  });

  // Paski zajętości - szerokość ustawiana z JS, bo CSP blokuje style inline.
  document.querySelectorAll(".meter-fill[data-percent]").forEach(function (el) {
    var pct = parseFloat(el.dataset.percent);
    el.style.width = Math.max(0, Math.min(100, isNaN(pct) ? 0 : pct)) + "%";
  });

  // Filtrowanie długich tabel (oprogramowanie, usługi) po stronie przeglądarki.
  document.querySelectorAll("[data-filter-for]").forEach(function (input) {
    var table = document.getElementById(input.dataset.filterFor);
    if (!table) { return; }
    input.addEventListener("input", function () {
      var needle = input.value.trim().toLowerCase();
      table.querySelectorAll("tbody tr").forEach(function (row) {
        row.hidden = needle !== "" && row.textContent.toLowerCase().indexOf(needle) === -1;
      });
    });
  });

  // Sortowanie tabel "sortowalna": klik w nagłówek sortuje rosnąco, drugi -
  // malejąco. Komórka z datą-sort sortuje się po tej wartości (np. bajty
  // zamiast "10.0 TB" i "2.2 GB" jako tekstu); reszta jak tekst, z liczbami
  // w środku ("osd.12" po "osd.9"). Ukryte filtrem wiersze zostają ukryte.
  document.querySelectorAll("table.sortowalna").forEach(function (tabela) {
    var naglowki = tabela.querySelectorAll("thead th");
    var porownaj = new Intl.Collator("pl", { numeric: true, sensitivity: "base" }).compare;
    var LICZBA = /^-?\d+(\.\d+)?(e[-+]?\d+)?$/i;
    function wartosc(wiersz, i) {
      var komorka = wiersz.cells[i];
      if (!komorka) { return ""; }
      return komorka.hasAttribute("data-sort") ? komorka.getAttribute("data-sort") : komorka.textContent.trim();
    }
    naglowki.forEach(function (th, i) {
      th.classList.add("sortuj");
      th.setAttribute("title", "Sortuj");
      th.addEventListener("click", function () {
        var malejaco = th.classList.contains("sort-rosnaco");
        naglowki.forEach(function (inny) { inny.classList.remove("sort-rosnaco", "sort-malejaco"); });
        th.classList.add(malejaco ? "sort-malejaco" : "sort-rosnaco");
        var tbody = tabela.tBodies[0];
        var wiersze = Array.prototype.slice.call(tbody.rows);
        wiersze.sort(function (a, b) {
          var x = wartosc(a, i), y = wartosc(b, i);
          var wynik = LICZBA.test(x) && LICZBA.test(y) ? parseFloat(x) - parseFloat(y) : porownaj(x, y);
          return malejaco ? -wynik : wynik;
        });
        wiersze.forEach(function (w) { tbody.appendChild(w); });
      });
    });
  });

  // Potwierdzenie operacji nieodwracalnych.
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.dataset.confirm)) { event.preventDefault(); }
    });
  });

  // Formularze administracyjne kierowane do wybranej firmy: adres akcji
  // zawiera znacznik PODMIEŃ, który zastępujemy identyfikatorem z listy.
  document.querySelectorAll("form[data-tenant-form]").forEach(function (form) {
    var select = form.querySelector("[data-tenant-select]");
    if (!select) { return; }
    form.addEventListener("submit", function (event) {
      if (!select.value) {
        event.preventDefault();
        window.alert("Wybierz firmę.");
        return;
      }
      form.action = form.action.replace("PODMIEN", encodeURIComponent(select.value));
    });
  });

  // Zaznaczanie wszystkich maszyn na liście aktualizacji.
  document.querySelectorAll("[data-zaznacz-wszystkie]").forEach(function (box) {
    box.addEventListener("change", function () {
      var tabela = box.closest("table");
      if (!tabela) { return; }
      tabela.querySelectorAll('tbody input[type="checkbox"]').forEach(function (pole) {
        pole.checked = box.checked;
      });
    });
  });

  // Przełącznik firmy dla superadmina.
  document.querySelectorAll("select[data-autosubmit]").forEach(function (select) {
    select.addEventListener("change", function () { select.form.submit(); });
    // Skoro lista wysyła formularz sama, przycisk obok niczego nie wnosi.
    // Chowamy go dopiero tutaj: bez skryptu jest jedynym sposobem zmiany firmy.
    var zapasowy = select.form && select.form.querySelector("[data-zapasowy]");
    if (zapasowy) { zapasowy.hidden = true; }
  });

  // Przełącznik motywu: system -> jasny -> ciemny -> system.
  //
  // Wybór trzymamy w ciasteczku, a nie w localStorage, bo atrybut data-theme
  // wstawia serwer przy renderowaniu strony - dzięki temu przy wejściu nie
  // miga wersja jasna, zanim JavaScript zdąży cokolwiek zrobić.
  var KOLEJNOSC = ["", "jasny", "ciemny"];

  document.querySelectorAll("[data-motyw]").forEach(function (przycisk) {
    przycisk.addEventListener("click", function () {
      var obecny = document.documentElement.getAttribute("data-theme") || "";
      var nastepny = KOLEJNOSC[(KOLEJNOSC.indexOf(obecny) + 1) % KOLEJNOSC.length];

      if (nastepny) {
        document.documentElement.setAttribute("data-theme", nastepny);
      } else {
        document.documentElement.removeAttribute("data-theme");
      }

      // Rok ważności; SameSite=Lax wystarcza, bo to zwykła preferencja widoku.
      var atrybuty = "; path=/; max-age=31536000; SameSite=Lax";
      if (location.protocol === "https:") {
        atrybuty += "; Secure";
      }
      document.cookie = "cmdb_motyw=" + nastepny + atrybuty;
    });
  });


  // --- hasła ---------------------------------------------------------------

  function poleObok(przycisk) {
    var grupa = przycisk.closest(".pole-hasla");
    return grupa ? grupa.querySelector("input") : null;
  }

  // Podgląd hasła na żądanie. Domyślnie zakryte: hasło wpisywane w panelu
  // widzi każdy, kto akurat patrzy w ekran, a odsłania się je tylko na czas
  // przepisania.
  document.querySelectorAll("[data-pokaz-haslo]").forEach(function (przycisk) {
    przycisk.addEventListener("click", function () {
      var pole = poleObok(przycisk);
      if (!pole) { return; }
      var zakryte = pole.type === "password";
      pole.type = zakryte ? "text" : "password";
      przycisk.textContent = zakryte ? "Ukryj" : "Pokaż";
      przycisk.setAttribute("aria-pressed", zakryte ? "true" : "false");
      pole.focus();
    });
  });

  // Generator hasła. Losowość bierzemy z crypto, nie z Math.random - to
  // drugie jest przewidywalne i nie nadaje się do niczego, co ma chronić
  // konto. Alfabet bez znaków mylących się przy przepisywaniu (0/O, 1/l/I).
  var ZNAKI = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  var DLUGOSC_LOSOWANEGO = 18;

  function losoweHaslo() {
    var bajty = new Uint32Array(DLUGOSC_LOSOWANEGO);
    window.crypto.getRandomValues(bajty);
    var wynik = "";
    for (var i = 0; i < bajty.length; i += 1) {
      wynik += ZNAKI[bajty[i] % ZNAKI.length];
    }
    return wynik;
  }

  document.querySelectorAll("[data-generuj-haslo]").forEach(function (przycisk) {
    przycisk.addEventListener("click", function () {
      var pole = poleObok(przycisk);
      if (!pole) { return; }
      pole.value = losoweHaslo();
      // Odsłaniamy od razu: wygenerowanego hasła nie da się odczytać później,
      // więc zakryte byłoby hasłem, którego nikt nie zna.
      pole.type = "text";
      var podglad = przycisk.closest(".pole-hasla").querySelector("[data-pokaz-haslo]");
      if (podglad) {
        podglad.textContent = "Ukryj";
        podglad.setAttribute("aria-pressed", "true");
      }
      pole.focus();
      pole.select();
    });
  });

  // Okno ustawiania hasła wybranemu koncie. Jedno na stronę - adres konta
  // wstawiamy przy otwarciu, zamiast powielać formularz przy każdym wierszu.
  document.querySelectorAll("[data-okno-hasla]").forEach(function (okno) {
    var formularz = okno.querySelector("[data-okno-formularz]");
    var pole = okno.querySelector("[data-pole-hasla]");
    var etykieta = okno.querySelector("[data-okno-konto]");
    if (!formularz || !pole) { return; }

    okno.querySelectorAll("[data-okno-zamknij]").forEach(function (przycisk) {
      przycisk.addEventListener("click", function () { okno.close(); });
    });

    // Sprzątanie po zamknięciu - także klawiszem Escape, który omija przyciski.
    // Bez tego poprzednie hasło zostawałoby w polu, odsłonięte, do następnego
    // otwarcia okna.
    okno.addEventListener("close", function () {
      pole.value = "";
      pole.type = "password";
      var podglad = okno.querySelector("[data-pokaz-haslo]");
      if (podglad) {
        podglad.textContent = "Pokaż";
        podglad.setAttribute("aria-pressed", "false");
      }
    });

    document.querySelectorAll("[data-haslo-akcja]").forEach(function (przycisk) {
      przycisk.addEventListener("click", function () {
        formularz.action = przycisk.dataset.hasloAkcja;
        if (etykieta) { etykieta.textContent = przycisk.dataset.hasloKonto || ""; }
        okno.showModal();
        pole.focus();
      });
    });
  });

  // Wirtualizacja: kliknięcie wiersza źródła odczytu filtruje drzewo (link
  // w kolumnie adresu robi to samo bez JS). Linki w wierszu działają po swojemu.
  document.querySelectorAll(".wirt-zrodlo[data-href]").forEach(function (wiersz) {
    wiersz.addEventListener("click", function (event) {
      if (event.target.closest("a, button")) { return; }
      var adres = wiersz.dataset.href;
      var szukane = document.querySelector("[data-wirt-szukaj]");
      if (szukane && szukane.value.trim()) {
        adres += (adres.indexOf("?") === -1 ? "?" : "&") + "q=" + encodeURIComponent(szukane.value.trim());
      }
      window.location.href = adres;
    });
  });

  // Wirtualizacja: wyszukiwarka po całym drzewie, także zwiniętym. Każde
  // słowo zapytania musi wystąpić (VM: nazwa, IP, MAC, DNS/hostname z agenta,
  // UUID, projekt...; host: nazwa, IP, IPMI, numer seryjny). Trafienia się
  // rozwijają, reszta znika; puste pole wraca do zwiniętego drzewa.
  (function () {
    var pole = document.querySelector("[data-wirt-szukaj]");
    if (!pole) { return; }
    var wynik = document.querySelector("[data-wirt-wynik]");
    var brak = document.querySelector("[data-wirt-brak]");
    var klastry = document.querySelectorAll("details.wirt-klaster:not(.wirt-zrodla-panel)");

    function pasuje(tekst, slowa) {
      for (var i = 0; i < slowa.length; i++) {
        if (tekst.indexOf(slowa[i]) === -1) { return false; }
      }
      return true;
    }

    function filtruj() {
      var zapytanie = pole.value.trim().toLowerCase();
      var slowa = zapytanie ? zapytanie.split(/\s+/) : [];
      var vmTrafione = 0, hostyTrafione = 0;
      klastry.forEach(function (klaster) {
        var cosWKlastrze = slowa.length > 0 && !!klaster.dataset.szukaj && pasuje(klaster.dataset.szukaj, slowa);
        if (cosWKlastrze) { hostyTrafione++; }
        klaster.querySelectorAll("details.wirt-host").forEach(function (host) {
          var hostPasuje = slowa.length > 0 && pasuje(host.dataset.szukaj || "", slowa);
          var vmWHoscie = 0;
          host.querySelectorAll("tr.wirt-vm").forEach(function (wiersz) {
            // Trafiony host pokazuje wszystkie swoje maszyny.
            var widoczny = !slowa.length || hostPasuje || pasuje(wiersz.dataset.szukaj || "", slowa);
            wiersz.hidden = !widoczny;
            if (widoczny && slowa.length && !hostPasuje) { vmWHoscie++; }
          });
          var pokaz = !slowa.length || hostPasuje || vmWHoscie > 0;
          host.hidden = !pokaz;
          host.open = slowa.length > 0 && vmWHoscie > 0;
          if (hostPasuje) { hostyTrafione++; }
          vmTrafione += vmWHoscie;
          if (pokaz) { cosWKlastrze = true; }
        });
        klaster.hidden = slowa.length > 0 && !cosWKlastrze;
        klaster.open = slowa.length > 0 && cosWKlastrze;
      });
      if (wynik) {
        wynik.textContent = slowa.length
          ? "znaleziono: maszyny " + vmTrafione + ", hosty " + hostyTrafione : "";
      }
      if (brak) { brak.hidden = !slowa.length || vmTrafione + hostyTrafione > 0; }
      // Zapytanie w adresie - wynik da się odświeżyć i komuś wysłać.
      if (window.history && window.history.replaceState) {
        var url = new URL(window.location.href);
        if (zapytanie) { url.searchParams.set("q", pole.value.trim()); } else { url.searchParams.delete("q"); }
        window.history.replaceState(null, "", url.toString());
      }
    }

    var opoznienie = null;
    pole.addEventListener("input", function () {
      clearTimeout(opoznienie);
      opoznienie = setTimeout(filtruj, 120);
    });
    pole.form.addEventListener("submit", function (event) { event.preventDefault(); filtruj(); });
    pole.addEventListener("keydown", function (event) {
      if (event.key === "Escape") { pole.value = ""; filtruj(); }
    });
    if (pole.value.trim()) { filtruj(); }
  })();
  // Rozwiń / zwiń wszystkie klastry i hosty naraz.
  document.querySelectorAll("[data-wirt-rozwin]").forEach(function (przycisk) {
    przycisk.addEventListener("click", function () {
      var otworz = przycisk.dataset.wirtRozwin === "1";
      document.querySelectorAll("details.wirt-klaster:not(.wirt-zrodla-panel), details.wirt-host").forEach(function (d) {
        d.open = otworz;
      });
    });
  });

  // Globalna wyszukiwarka w górnym pasku. Bez JS formularz idzie na /szukaj;
  // z JS podpowiada wyniki w trakcie pisania. Strzałki wybierają, Enter
  // otwiera wybrany wynik (albo pełną stronę wyników), Esc zamyka, "/"
  // przenosi kursor do pola z dowolnego miejsca strony.
  (function () {
    var form = document.querySelector("[data-szukaj-globalne]");
    if (!form) { return; }
    var pole = form.querySelector("input[name=q]");
    var lista = form.querySelector(".szukaj-podpowiedzi");
    var opoznienie = null, ostatnie = "", aktywny = -1, licznik = 0;

    function linki() { return lista.querySelectorAll("a"); }
    function zamknij() { lista.hidden = true; aktywny = -1; }
    function zaznacz(i) {
      var l = linki();
      if (!l.length) { return; }
      aktywny = (i + l.length) % l.length;
      l.forEach(function (a, n) { a.classList.toggle("aktywny", n === aktywny); });
      l[aktywny].scrollIntoView({ block: "nearest" });
    }
    function element(tag, klasa, tekst) {
      var e = document.createElement(tag);
      if (klasa) { e.className = klasa; }
      if (tekst) { e.textContent = tekst; }
      return e;
    }
    function pokaz(q, wyniki) {
      lista.innerHTML = "";
      aktywny = -1;
      if (!wyniki.length) {
        lista.appendChild(element("div", "pusto", "Nic nie znaleziono dla „" + q + "”."));
      }
      wyniki.forEach(function (w) {
        var a = element("a");
        a.href = w.url;
        a.setAttribute("role", "option");
        a.appendChild(element("span", "rodzaj", w.rodzaj));
        a.appendChild(element("span", "nazwa", w.nazwa));
        if (w.opis) { a.appendChild(element("span", "opis", w.opis)); }
        lista.appendChild(a);
      });
      var wszystkie = element("a", "wszystkie", "Wszystkie wyniki dla „" + q + "” →");
      wszystkie.href = "/szukaj?q=" + encodeURIComponent(q);
      lista.appendChild(wszystkie);
      lista.hidden = false;
    }
    function szukaj() {
      var q = pole.value.trim();
      if (q.length < 2) { ostatnie = q; zamknij(); return; }
      if (q === ostatnie && !lista.hidden) { return; }
      ostatnie = q;
      var numer = ++licznik;
      fetch("/szukaj.json?q=" + encodeURIComponent(q), { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (dane) {
          // Odpowiedź na starsze zapytanie nie nadpisuje nowszej.
          if (dane && numer === licznik && document.activeElement === pole) { pokaz(q, dane.wyniki || []); }
        })
        .catch(function () { /* bez podpowiedzi zostaje zwykły formularz */ });
    }

    pole.addEventListener("input", function () {
      clearTimeout(opoznienie);
      opoznienie = setTimeout(szukaj, 180);
    });
    pole.addEventListener("focus", function () { if (pole.value.trim().length >= 2) { ostatnie = ""; szukaj(); } });
    pole.addEventListener("keydown", function (event) {
      if (event.key === "ArrowDown") { event.preventDefault(); if (lista.hidden) { szukaj(); } else { zaznacz(aktywny + 1); } }
      else if (event.key === "ArrowUp") { event.preventDefault(); zaznacz(aktywny - 1); }
      else if (event.key === "Escape") { zamknij(); pole.blur(); }
      else if (event.key === "Enter" && aktywny >= 0 && !lista.hidden) {
        event.preventDefault();
        window.location.href = linki()[aktywny].href;
      }
    });
    document.addEventListener("click", function (event) { if (!form.contains(event.target)) { zamknij(); } });
    document.addEventListener("keydown", function (event) {
      var cel = event.target;
      var pisze = cel && (cel.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(cel.tagName));
      if (event.key === "/" && !pisze && !event.ctrlKey && !event.metaKey && !event.altKey) {
        event.preventDefault();
        pole.focus();
        pole.select();
      }
    });
  })();

  // Listy, które po wyborze przenoszą na wskazany adres.
  document.querySelectorAll("[data-autonawigacja]").forEach(function (lista) {
    lista.addEventListener("change", function () {
      if (lista.value) { window.location.href = lista.value; }
    });
  });

  // Sekcje edytowane dopiero po kliknięciu "Edytuj": domyślnie widać sam
  // odczyt, formularz wychodzi na jego miejsce, "Anuluj" przywraca odczyt
  // i cofa niezapisane zmiany.
  function przelaczEdycje(id, edycja) {
    var formularz = document.getElementById(id);
    var odczyt = document.querySelector('[data-edycja-odczyt="' + id + '"]');
    if (!formularz || !odczyt) { return; }
    formularz.hidden = !edycja;
    odczyt.hidden = edycja;
    if (edycja) {
      var pierwsze = formularz.querySelector("select, input:not([type=hidden])");
      if (pierwsze) { pierwsze.focus(); }
    } else {
      formularz.reset();
    }
  }
  document.querySelectorAll("[data-edycja-wlacz]").forEach(function (przycisk) {
    przycisk.addEventListener("click", function () { przelaczEdycje(przycisk.dataset.edycjaWlacz, true); });
  });
  document.querySelectorAll("[data-edycja-anuluj]").forEach(function (przycisk) {
    przycisk.addEventListener("click", function () { przelaczEdycje(przycisk.dataset.edycjaAnuluj, false); });
  });

  // Wspólne natywne okna: changelog wydania i podgląd relacji zasobu.
  document.querySelectorAll("[data-dialog-open]").forEach(function (przycisk) {
    przycisk.addEventListener("click", function () {
      var okno = document.getElementById(przycisk.dataset.dialogOpen);
      if (okno && typeof okno.showModal === "function") { okno.showModal(); }
    });
  });
  document.querySelectorAll("dialog [data-dialog-close]").forEach(function (przycisk) {
    przycisk.addEventListener("click", function () {
      var okno = przycisk.closest("dialog");
      if (okno) { okno.close(); }
    });
  });
  document.querySelectorAll("dialog.modal-card").forEach(function (okno) {
    okno.addEventListener("click", function (event) {
      if (event.target === okno) { okno.close(); }
    });
  });


  // Czas w strefie czytającego.
  //
  // Serwer liczy i zapisuje wszystko w UTC, bo strefa serwera nie może wpływać
  // na dane. Ale człowiek ogląda raport u siebie i "16:25 UTC" zmusza go do
  // przeliczania w pamięci. Atrybut datetime pozostaje jednoznaczny (UTC),
  // podmieniamy tylko to, co widać.
  //
  // Bez tego skryptu strona nadal pokazuje poprawną godzinę UTC - dlatego
  // przeliczanie jest tutaj, a nie w szablonie.
  (function () {
    var elementy = document.querySelectorAll("time[data-czas]");
    if (!elementy.length) { return; }

    var strefa = "";
    try {
      strefa = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    } catch (e) {
      strefa = "";
    }

    var format;
    try {
      format = new Intl.DateTimeFormat(undefined, {
        year: "numeric", month: "2-digit", day: "2-digit",
        hour: "2-digit", minute: "2-digit", hour12: false
      });
    } catch (e) {
      return;                       // bez Intl zostawiamy zapis UTC
    }

    elementy.forEach(function (el) {
      var chwila = new Date(el.getAttribute("datetime"));
      if (isNaN(chwila.getTime())) { return; }   // nie psujemy tego, co widać
      // Podpowiedź zachowuje zapis UTC - przy zgłaszaniu błędu i porównywaniu
      // z logami serwera to ta wartość jest wspólnym punktem odniesienia.
      el.title = el.textContent.trim() + (strefa ? "  (pokazano w strefie " + strefa + ")" : "");
      el.textContent = format.format(chwila).replace(",", "");
    });
  })();


  // Rozpoznawanie formatu przy wpisywaniu.
  //
  // To jest WYGODA, nie zabezpieczenie: serwer sprawdza dokładnie te same
  // wzorce jeszcze raz przy zapisie. Tutaj chodzi tylko o to, żeby człowiek
  // zobaczył błąd od razu, a nie po przeładowaniu strony.
  (function () {
    var wzorce = {
      kod_pocztowy: /^\d{2}-\d{3}$/,
      email: /^[^@\s]+@[^@\s.]+(\.[^@\s.]+)+$/,
      telefon: /^\+?[\d ]{6,20}$/,
      url: /^https?:\/\/[^\s/]+\.[^\s]*$/,
      nip: /^\d{10}$/
    };

    function nipPoprawny(cyfry) {
      var wagi = [6, 5, 7, 2, 3, 4, 5, 6, 7], suma = 0;
      for (var i = 0; i < 9; i++) { suma += wagi[i] * parseInt(cyfry[i], 10); }
      suma = suma % 11;
      return suma !== 10 && suma === parseInt(cyfry[9], 10);
    }

    function porzadkuj(format, wartosc) {
      var czysty = wartosc.trim();
      if (format === "kod_pocztowy") {
        var cyfry = czysty.replace(/\D/g, "");
        return cyfry.length === 5 ? cyfry.slice(0, 2) + "-" + cyfry.slice(2) : czysty;
      }
      if (format === "email") { return czysty.toLowerCase(); }
      if (format === "nip") { return czysty.replace(/\D/g, ""); }
      if (format === "url" && czysty && !/^https?:\/\//i.test(czysty)) {
        return "https://" + czysty;
      }
      return czysty;
    }

    document.querySelectorAll("[data-format]").forEach(function (pole) {
      var format = pole.dataset.format;
      pole.addEventListener("blur", function () {
        if (!pole.value.trim()) { pole.setCustomValidity(""); return; }
        // Porządkujemy dopiero po wyjściu z pola - poprawianie w trakcie
        // pisania przestawia kursor i walczy z człowiekiem.
        pole.value = porzadkuj(format, pole.value);
        var wzorzec = wzorce[format];
        var dobrze = !wzorzec || wzorzec.test(pole.value);
        if (dobrze && format === "nip") { dobrze = nipPoprawny(pole.value); }
        pole.setCustomValidity(dobrze ? "" : "Sprawdź format tego pola.");
        pole.setAttribute("aria-invalid", dobrze ? "false" : "true");
      });
      pole.addEventListener("input", function () { pole.setCustomValidity(""); });
    });
  })();


  // Formularz dodawania sprzętu dostraja się do wybranego rodzaju.
  //
  // Zestawy pól wszystkich rodzajów przychodzą ze stroną, więc zmiana rodzaju
  // przestawia formularz od razu. Przeładowanie strony byłoby prostsze, ale
  // skasowałoby wszystko, co człowiek zdążył już wpisać wyżej - a rodzaj
  // zmienia się zwykle po zorientowaniu się, że wybrało się zły.
  (function () {
    var wybor = document.querySelector("[data-rodzaj-sprzetu]");
    if (!wybor) { return; }
    var blok = document.querySelector("[data-pola-rodzaju]");
    var lista = document.querySelector("[data-pola-rodzaju-lista]");
    var legenda = document.querySelector("[data-legenda-rodzaju]");
    if (!blok || !lista) { return; }

    var wszystkie;
    try {
      wszystkie = JSON.parse(wybor.dataset.pola || "{}");
    } catch (e) {
      return;                       // bez danych zostawiamy formularz w spokoju
    }

    function el(nazwa, klasa, tresc) {
      var w = document.createElement(nazwa);
      if (klasa) { w.className = klasa; }
      if (tresc !== undefined) { w.textContent = tresc; }
      return w;
    }

    function kontrolka(pole) {
      var nazwa = "pole_" + pole.klucz;
      if (pole.typ === "wybor") {
        var select = el("select");
        select.id = nazwa; select.name = nazwa;
        select.appendChild(new Option("—", ""));
        (pole.opcje || []).forEach(function (o) { select.appendChild(new Option(o, o)); });
        return select;
      }
      if (pole.typ === "logiczna") {
        var etykieta = el("label", "kolumna-wybor");
        var znacznik = el("input");
        znacznik.type = "checkbox"; znacznik.id = nazwa; znacznik.name = nazwa;
        znacznik.value = "tak";
        etykieta.appendChild(znacznik);
        etykieta.appendChild(el("span", null, "tak"));
        return etykieta;
      }
      if (pole.typ === "notatka") {
        var obszar = el("textarea");
        obszar.id = nazwa; obszar.name = nazwa; obszar.rows = 2;
        obszar.maxLength = 2000;
        return obszar;
      }
      var input = el("input");
      input.id = nazwa; input.name = nazwa;
      if (pole.typ === "liczba") {
        input.type = "number"; input.step = "any";
        if (pole.min !== undefined && pole.min !== null) { input.min = pole.min; }
        if (pole.max !== undefined && pole.max !== null) { input.max = pole.max; }
      } else if (pole.typ === "data") {
        input.type = "date";
      } else {
        input.type = "text";
        input.maxLength = 500;
        if (pole.format) { input.dataset.format = pole.format; }
        if (pole.podpowiedz) { input.placeholder = pole.podpowiedz; }
      }
      return input;
    }

    function rysuj() {
      var pola = wszystkie[wybor.value] || [];
      lista.textContent = "";
      blok.hidden = !pola.length;
      if (legenda) {
        var wybrana = wybor.options[wybor.selectedIndex];
        legenda.textContent = "Właściwe dla rodzaju: " + (wybrana ? wybrana.text : "");
      }
      pola.forEach(function (pole) {
        var kolumna = el("div", "pole");
        var opis = el("label", null, pole.etykieta);
        opis.htmlFor = "pole_" + pole.klucz;
        if (pole.wymagane) {
          var gwiazdka = el("span", "wymagane", "*");
          gwiazdka.title = "pole wymagane";
          opis.appendChild(gwiazdka);
        }
        kolumna.appendChild(opis);
        kolumna.appendChild(kontrolka(pole));
        lista.appendChild(kolumna);
      });
    }

    wybor.addEventListener("change", rysuj);
    rysuj();
  })();

})();

// Przełączanie pełnego układu portalu. Wybór dotyczy portalu firmowego i
// panelu administratora oraz jest zachowany pomiędzy kolejnymi stronami.
(function () {
  "use strict";
  document.querySelectorAll("[data-layout-switch]").forEach(function (button) {
    button.addEventListener("click", function (event) {
      event.preventDefault();
      var layout = button.getAttribute("data-layout-switch") === "classic" ? "classic" : "modern";
      document.cookie = "cmdb_layout=" + layout + "; Path=/; Max-Age=31536000; SameSite=Lax";
      window.location.reload();
    });
  });
})();

// Zwijane grupy menu. Zwinięte grupy jadą w ciasteczku, żeby serwer rysował
// menu od razu w tym samym stanie (patrz _menu.html). Zapisujemy stan
// wszystkich grup widocznych na stronie, a klucze grup z drugiego układu
// (portal / panel administratora) przepisujemy bez zmian.
(function () {
  "use strict";
  var klucz = "cmdb_menu_zwiniete";
  var grupy = document.querySelectorAll("[data-nav-group]");
  if (!grupy.length) { return; }

  function zapisane() {
    var wpisy = document.cookie ? document.cookie.split("; ") : [];
    for (var i = 0; i < wpisy.length; i++) {
      var para = wpisy[i].split("=");
      if (para[0] === klucz) { return para.slice(1).join("=").split(".").filter(Boolean); }
    }
    return [];
  }

  function zapisz() {
    var tutaj = {};
    var zwiniete = [];
    grupy.forEach(function (g) {
      var k = g.getAttribute("data-nav-group");
      tutaj[k] = true;
      if (g.classList.contains("is-zwinieta")) { zwiniete.push(k); }
    });
    zapisane().forEach(function (k) { if (!tutaj[k]) { zwiniete.push(k); } });
    document.cookie = klucz + "=" + zwiniete.join(".") + "; Path=/; Max-Age=31536000; SameSite=Lax";
  }

  grupy.forEach(function (g) {
    var przycisk = g.querySelector("[data-nav-group-toggle]");
    if (!przycisk) { return; }
    przycisk.addEventListener("click", function () {
      var zwinieta = g.classList.toggle("is-zwinieta");
      przycisk.setAttribute("aria-expanded", zwinieta ? "false" : "true");
      zapisz();
    });
  });
})();

// Menu konta w górnym pasku: <details> otwiera się sam, tutaj tylko
// zamykanie klikiem poza menu i klawiszem Esc.
(function () {
  "use strict";
  var menu = document.querySelectorAll("[data-konto-menu]");
  if (!menu.length) { return; }
  document.addEventListener("click", function (event) {
    menu.forEach(function (m) {
      if (m.open && !m.contains(event.target)) { m.open = false; }
    });
  });
  document.addEventListener("keydown", function (event) {
    if (event.key !== "Escape") { return; }
    menu.forEach(function (m) {
      if (m.open) { m.open = false; m.querySelector("summary").focus(); }
    });
  });
})();

// Formularz monitorowanej usługi: pola zależne od sposobu sprawdzenia.
// Ścieżka HTTP nie ma sensu przy sprawdzeniu TCP, a nazwa w certyfikacie
// przy protokole bez TLS - pokazywanie ich zawsze każe wypełniać pola,
// które i tak zostaną pominięte przy zapisie. Bez skryptu widać wszystkie
// pola i formularz nadal działa; serwer i tak sprawdza je od nowa.
(function () {
  "use strict";
  var Z_TLS = ["tls", "https"];
  var Z_HTTP = ["http", "https"];

  document.querySelectorAll("[data-monitoring-form]").forEach(function (form) {
    var wybor = form.querySelector("[data-monitoring-protokol]");
    var port = form.querySelector("[data-monitoring-port]");
    var blokHttp = form.querySelector("[data-monitoring-http]");
    var blokTls = form.querySelector("[data-monitoring-tls]");
    if (!wybor) { return; }

    // Port sprzed zmiany, żeby nie nadpisać wartości wpisanej ręcznie:
    // ktoś, kto wpisał 8443, nie chce dostać z powrotem 443 tylko dlatego,
    // że przełączył sposób sprawdzenia.
    var poprzedniDomyslny = wybor.options[wybor.selectedIndex]
      ? wybor.options[wybor.selectedIndex].dataset.port : null;

    function rysuj() {
      var wybrany = wybor.value;
      if (blokHttp) { blokHttp.hidden = Z_HTTP.indexOf(wybrany) === -1; }
      if (blokTls) { blokTls.hidden = Z_TLS.indexOf(wybrany) === -1; }

      var domyslny = wybor.options[wybor.selectedIndex]
        ? wybor.options[wybor.selectedIndex].dataset.port : null;
      if (port && domyslny && (!port.value || port.value === poprzedniDomyslny)) {
        port.value = domyslny;
      }
      poprzedniDomyslny = domyslny;
    }

    wybor.addEventListener("change", rysuj);
    rysuj();
  });

  // --- rodzaj konta panelu -------------------------------------------------
  // Formularz konta pokazywał naraz wszystkie pola: rodzaj, firmę i role -
  // także wtedy, gdy do wybranego rodzaju nie pasowały. Superadmin nie ma
  // firmy, audytor nie ma roli (nigdzie nie zapisuje), a technik dostaje firmy
  // w osobnej kolumnie. Pole, którego wartość i tak nic nie zmienia, tylko
  // podpowiada, że coś znaczy.
  //
  // Pola niepasujące do rodzaju są WYŁĄCZANE, a nie tylko chowane: wyłączone
  // pole nie idzie w formularzu, więc serwer nie dostaje wartości, której nikt
  // nie widział na ekranie.
  document.querySelectorAll("[data-konto-form]").forEach(function (form) {
    var wybor = form.querySelector("[data-konto-zakres]");
    if (!wybor) { return; }
    var opis = form.querySelector("[data-konto-opis]")
      || (form.parentElement && form.parentElement.querySelector("[data-konto-opis]"));

    function rysuj() {
      var opcja = wybor.options[wybor.selectedIndex];
      var pasuje = (opcja && opcja.dataset.pola ? opcja.dataset.pola : "").split(" ");

      form.querySelectorAll("[data-konto-pole]").forEach(function (blok) {
        var potrzebne = pasuje.indexOf(blok.dataset.kontoPole) !== -1;
        blok.hidden = !potrzebne;
        blok.querySelectorAll("input, select").forEach(function (pole) {
          pole.disabled = !potrzebne;
        });
      });
      if (opis && opcja) { opis.textContent = opcja.dataset.opis || ""; }
    }

    wybor.addEventListener("change", rysuj);
    rysuj();
  });

  // --- podsumowanie przy zamykaniu zgłoszenia -------------------------------
  // Treść doklejana do maila o zakończeniu ma sens tylko wtedy, gdy zgłoszenie
  // właśnie się zamyka. Przy pozostałych statusach nic nie wychodzi, a przy
  // zgłoszeniu już zamkniętym nie ma przejścia, więc i maila. Bez skryptu pole
  // zostaje widoczne - puste niczego nie psuje.
  document.querySelectorAll("[data-status-wybor]").forEach(function (wybor) {
    var form = wybor.closest("form");
    var blok = form && form.querySelector("[data-status-podsumowanie]");
    if (!blok) { return; }
    var juzZamkniete = wybor.dataset.statusWybor === "zamkniete";

    function rysuj() {
      blok.hidden = juzZamkniete || wybor.value !== "zamkniete";
    }

    wybor.addEventListener("change", rysuj);
    rysuj();
  });

  // --- znacznik "czeka na odpowiedź" ---------------------------------------
  // Panel jest składany na serwerze, więc bez tego licznik zmieniałby się
  // dopiero przy przejściu na inną stronę - a technik siedzi na jednym
  // ekranie długimi kwadransami i to właśnie wtedy przychodzi poczta.
  //
  // Odpytywanie NICZEGO nie oznacza jako załatwione. Licznik kasuje wyłącznie
  // odpowiedź wysłana do klienta, więc może tu spokojnie chodzić w kółko.
  document.querySelectorAll("[data-czeka]").forEach(function (znacznik) {
    var liczba = znacznik.querySelector("[data-czeka-liczba]");
    var napis = znacznik.querySelector("[data-czeka-napis]");
    if (!liczba || !napis) { return; }

    var CO_ILE = 60000;
    var bledy = 0;

    function pokaz(ile) {
      znacznik.classList.toggle("czeka-sa", ile > 0);
      liczba.textContent = ile > 0 ? String(ile) : "";
      napis.textContent = ile > 0 ? "Czeka na odpowiedź" : "Wszystko odpisane";
    }

    function sprawdz() {
      fetch("/helpdesk/licznik", { headers: { "Accept": "application/json" } })
        .then(function (odp) {
          if (!odp.ok) { throw new Error(odp.status); }
          return odp.json();
        })
        .then(function (dane) {
          bledy = 0;
          pokaz(Number(dane.czeka) || 0);
        })
        .catch(function () {
          // Zerwana sieć albo wygasła sesja. Zostawiamy ostatnią znaną liczbę
          // - wyzerowanie jej wyglądałoby jak "wszystko odpisane" i byłoby
          // po prostu nieprawda. Po kilku próbach przestajemy pytać, żeby nie
          // dobijać serwera, który i tak nie odpowiada.
          bledy += 1;
          if (bledy >= 5) { clearInterval(zegar); }
        });
    }

    var zegar = setInterval(sprawdz, CO_ILE);

    // Powrót do karty po dłuższej przerwie: sprawdzamy od razu, zamiast czekać
    // do końca bieżącego odstępu.
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) { sprawdz(); }
    });
  });
})();

// Okno szczegółów CVE na karcie maszyny. Link prowadzi do pełnej strony
// (działa bez skryptu); ze skryptem pobieramy samą treść i pokazujemy ją
// w oknie, żeby nie tracić miejsca na długiej liście podatności.
(function () {
  "use strict";
  var okno = null;

  function dajOkno() {
    if (okno) { return okno; }
    okno = document.createElement("dialog");
    okno.className = "modal-card modal-szeroki";
    okno.id = "okno-cve";
    document.body.appendChild(okno);
    okno.addEventListener("click", function (event) {
      if (event.target === okno || event.target.closest("[data-dialog-close]")) { okno.close(); }
    });
    return okno;
  }

  document.addEventListener("click", function (event) {
    var link = event.target.closest("a[data-cve-szczegoly]");
    if (!link || event.ctrlKey || event.metaKey || event.shiftKey || event.button !== 0) { return; }
    var dialog = dajOkno();
    if (typeof dialog.showModal !== "function") { return; }
    event.preventDefault();
    var komunikat = document.createElement("p");
    komunikat.className = "muted";
    komunikat.textContent = "Wczytywanie " + link.textContent.trim() + "…";
    dialog.replaceChildren(komunikat);
    dialog.showModal();
    fetch(link.href, { headers: { "X-Fragment": "1" }, credentials: "same-origin" })
      .then(function (odpowiedz) {
        if (!odpowiedz.ok) { throw new Error(odpowiedz.status); }
        return odpowiedz.text();
      })
      .then(function (html) { dialog.innerHTML = html; })
      .catch(function () { window.location.href = link.href; });
  });
})();
