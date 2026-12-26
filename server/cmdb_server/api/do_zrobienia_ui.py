"""Ekran "Do zrobienia" - sprawy ze wszystkich firm konta."""
from __future__ import annotations

from collections import Counter
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import PortalUser
from ..services import do_zrobienia
from ..services.auth import require_user, verify_csrf
from ..services.scoping import TenantContext
from .ui import render, resolve_tenant

router = APIRouter(tags=["do-zrobienia"])


def _adres(**parametry) -> str:
    pytanie = urlencode({k: v for k, v in parametry.items() if v})
    return f"/do-zrobienia?{pytanie}" if pytanie else "/do-zrobienia"


@router.get("/do-zrobienia", response_class=HTMLResponse)
def lista(
    request: Request,
    firma: str = Query("", max_length=63),
    rodzaj: str = Query("", max_length=20),
    sprawa: str = Query("", max_length=200),
    schowane: bool = Query(False),
    cofnij: str = Query("", max_length=200),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    firmy = do_zrobienia.firmy_listy(db, user)
    firma = firma if firma in {f.slug for f in firmy} else ""
    rodzaj = rodzaj if rodzaj in do_zrobienia.RODZAJE else ""

    wszystkie = do_zrobienia.zbierz(db, user)
    odlozone = do_zrobienia.odlozone(db, user)
    biezace = [s for s in wszystkie if s.klucz not in odlozone]
    ukryte = [s for s in wszystkie if s.klucz in odlozone]
    zrodlo = ukryte if schowane else biezace

    # Liczniki przy filtrach licza to, co zostanie PO kliknieciu, wiec kazdy
    # uwzglednia ten drugi filtr.
    w_firmie = [s for s in zrodlo if not firma or s.firma.slug == firma]
    w_rodzaju = [s for s in zrodlo if not rodzaj or s.rodzaj == rodzaj]
    widoczne = [s for s in w_firmie if not rodzaj or s.rodzaj == rodzaj]
    ile_w_firmie = Counter(s.firma.slug for s in w_rodzaju)
    pilne_w_firmie = {s.firma.slug for s in w_rodzaju if s.pilna}

    return render(
        request, "do_zrobienia.html", user, ctx, db,
        widoczne=widoczne,
        pilne=[s for s in widoczne if s.pilna],
        pozostale=[s for s in widoczne if not s.pilna],
        wybrana=next((s for s in widoczne if s.klucz == sprawa), widoczne[0] if widoczne else None),
        firmy=[f for f in firmy if ile_w_firmie[f.slug] or f.slug == firma],
        bez_spraw=[f for f in firmy if not ile_w_firmie[f.slug] and f.slug != firma],
        ile_w_firmie=ile_w_firmie, pilne_w_firmie=pilne_w_firmie,
        rodzaje=do_zrobienia.RODZAJE, ile_rodzaju=Counter(s.rodzaj for s in w_firmie),
        ile_wszystkich=len(w_firmie),
        firma=firma, rodzaj=rodzaj, schowane=schowane,
        ukrytych=len(ukryte), odlozone=odlozone, odlozenia=do_zrobienia.ODLOZENIA,
        cofnij=cofnij if cofnij in odlozone else "",
        razem_pilnych=sum(s.pilna for s in biezace), razem=len(biezace),
        odmiana=do_zrobienia.odmiana, adres=_adres,
    )


@router.post("/do-zrobienia/odloz")
def odloz(
    request: Request,
    klucz: str = Form(..., max_length=200),
    dni: int = Form(1),
    firma: str = Form("", max_length=63),
    rodzaj: str = Form("", max_length=20),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    verify_csrf(request, user, csrf_token)
    if dni not in do_zrobienia.ODLOZENIA:
        raise HTTPException(status_code=400, detail="nieznany termin")
    # Klucz musi byc z listy tego konta: inaczej formularz zapisywalby w bazie
    # dowolny tekst.
    if klucz not in {s.klucz for s in do_zrobienia.zbierz(db, user)}:
        raise HTTPException(status_code=404, detail="tej sprawy nie ma już na liście")
    do_zrobienia.odloz(db, user, klucz, dni)
    db.commit()
    return RedirectResponse(_adres(firma=firma, rodzaj=rodzaj, cofnij=klucz),
                            status_code=status.HTTP_303_SEE_OTHER)


@router.post("/do-zrobienia/przywroc")
def przywroc(
    request: Request,
    klucz: str = Form(..., max_length=200),
    firma: str = Form("", max_length=63),
    rodzaj: str = Form("", max_length=20),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    verify_csrf(request, user, csrf_token)
    do_zrobienia.przywroc(db, user, klucz)
    db.commit()
    return RedirectResponse(_adres(firma=firma, rodzaj=rodzaj, sprawa=klucz),
                            status_code=status.HTTP_303_SEE_OTHER)
