(() => {
  const csrf = document.getElementById('hd-csrf')?.value || '';
  let przeciagana = null;
  let blokujKlik = null;

  function aktualizujKolumny() {
    document.querySelectorAll('.hd-kolumna').forEach((kolumna) => {
      const lista = kolumna.querySelector('.hd-kolumna-lista');
      const licznik = kolumna.querySelector('.hd-kolumna-glowa .lp');
      const widoczne = lista.querySelectorAll('[data-hd-zgloszenie]').length;
      const ukryte = Number(licznik?.dataset.hdHidden || 0);
      if (licznik) licznik.textContent = String(widoczne + ukryte);

      let pusta = lista.querySelector('.hd-pusta');
      if (widoczne === 0) {
        if (!pusta) {
          pusta = document.createElement('p');
          pusta.className = 'muted small hd-pusta';
          pusta.textContent = '—';
          lista.appendChild(pusta);
        }
      } else if (pusta) {
        pusta.remove();
      }
    });
  }

  document.querySelectorAll('[data-hd-zgloszenie]').forEach((karta) => {
    karta.addEventListener('dragstart', (event) => {
      przeciagana = karta;
      blokujKlik = karta;
      karta.classList.add('hd-karta-przeciagnieta');
      event.dataTransfer.effectAllowed = 'move';
      event.dataTransfer.setData('text/plain', karta.dataset.hdZgloszenie);
    });

    karta.addEventListener('dragend', () => {
      karta.classList.remove('hd-karta-przeciagnieta');
      document.querySelectorAll('.hd-kolumna').forEach((k) => k.classList.remove('hd-kolumna-over'));
      przeciagana = null;
      setTimeout(() => { blokujKlik = null; }, 150);
    });

    karta.addEventListener('click', (event) => {
      if (blokujKlik === karta) event.preventDefault();
    });
  });

  document.querySelectorAll('.hd-kolumna').forEach((kolumna) => {
    kolumna.addEventListener('dragover', (event) => {
      if (!przeciagana) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = 'move';
      kolumna.classList.add('hd-kolumna-over');
    });

    kolumna.addEventListener('dragleave', (event) => {
      if (!kolumna.contains(event.relatedTarget)) kolumna.classList.remove('hd-kolumna-over');
    });

    kolumna.addEventListener('drop', async (event) => {
      event.preventDefault();
      kolumna.classList.remove('hd-kolumna-over');
      if (!przeciagana) return;

      const karta = przeciagana;
      const staraKolumna = karta.closest('.hd-kolumna');
      const nowyStatus = kolumna.dataset.hdStatus;
      if (staraKolumna === kolumna) return;

      const lista = kolumna.querySelector('.hd-kolumna-lista');
      lista.insertBefore(karta, lista.firstChild);
      karta.className = karta.className.replace(/hd-pas-[^\s]+/, `hd-pas-${nowyStatus}`);
      aktualizujKolumny();

      const dane = new URLSearchParams();
      dane.set('stan', nowyStatus);
      dane.set('csrf_token', csrf);

      try {
        const odpowiedz = await fetch(`/helpdesk/zgloszenie/${karta.dataset.hdZgloszenie}/status/ajax`, {
          method: 'POST',
          body: dane,
          headers: {'X-Requested-With': 'XMLHttpRequest'}
        });
        if (!odpowiedz.ok) throw new Error('Zmiana statusu nie powiodła się');
        const wynik = await odpowiedz.json();
        if (!wynik.ok) throw new Error('Zmiana statusu nie powiodła się');
      } catch (_) {
        staraKolumna.querySelector('.hd-kolumna-lista').appendChild(karta);
        karta.className = karta.className.replace(/hd-pas-[^\s]+/, `hd-pas-${staraKolumna.dataset.hdStatus}`);
        aktualizujKolumny();
        alert('Nie udało się zmienić statusu zgłoszenia.');
      }
    });
  });

  // Udana odpowiedz do klienta zmienia status w tle (patrz powiadomienie
  // w app.js) - karta przechodzi do swojej kolumny bez odswiezania strony.
  document.addEventListener('hd-odpisano', (event) => {
    const { zgloszenie, status } = event.detail;
    const karta = document.querySelector(`[data-hd-zgloszenie="${zgloszenie}"]`);
    const lista = document.querySelector(`[data-hd-status="${status}"] .hd-kolumna-lista`);
    if (!karta || !lista) return;
    karta.classList.remove('hd-karta-czeka');
    karta.querySelector('.znacznik-czeka')?.remove();
    if (karta === przeciagana || karta.closest('.hd-kolumna-lista') === lista) return;
    lista.insertBefore(karta, lista.firstChild);
    karta.className = karta.className.replace(/hd-pas-[^\s]+/, `hd-pas-${status}`);
    aktualizujKolumny();
  });

  aktualizujKolumny();
})();
