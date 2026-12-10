"""Kontrakt raportu dostępności: agent -> serwer.

Sedno tego kontraktu jest w tym, czego w nim NIE MA. Agent sonduje co minutę,
ale nie przysyła sondy - przysyła podsumowanie okresu ("od 12:30 do 12:45,
15 sond, 9 udanych") i to, czego brakowało ("12:34:34 - 12:40:22, connection
refused"). Doba monitorowania co minutę to 96 wierszy zamiast 1440, a procent
dostępności wychodzi z nich dokładnie ten sam.

Certyfikat jedzie cały wyłącznie przy zmianie odcisku. Odcisk liczy agent
(hashlib wystarczy), a rozbiera go serwer, bo agent chodzi na samej
bibliotece standardowej, w której nie ma parsera X.509.

Każde pole jest ograniczone co do długości i zakresu: raport przychodzi
z maszyny w sieci klienta i jest danymi, a nie prawda o świecie.
"""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

# Wersja kontraktu. Starszy agent i nowszy serwer muszą się rozpoznać.
MONITORING_PROTOCOL = 1

# Ile celów zmieści się w jednym raporcie. Ograniczenie nie jest teoretyczne:
# raport przychodzi z zewnątrz i musi mieć skończony rozmiar, zanim zaczniemy
# go rozbierać.
MAKS_CELOW = 500
MAKS_PRZERW = 200


class Przerwa(BaseModel):
    """Jedna przerwa w działaniu. Pusty ``do`` znaczy "trwa nadal"."""

    model_config = ConfigDict(extra="forbid")

    od: datetime
    do: datetime | None = None
    blad: str | None = Field(default=None, max_length=500)
    sond: int = Field(default=0, ge=0, le=1_000_000)

    @model_validator(mode="after")
    def _kolejnosc(self):
        if self.do is not None and self.do < self.od:
            raise ValueError("przerwa nie może kończyć się przed swoim początkiem")
        return self


class Okno(BaseModel):
    """Podsumowanie okresu raportowania jednego celu."""

    model_config = ConfigDict(extra="forbid")

    od: datetime
    do: datetime
    sond: int = Field(ge=0, le=1_000_000)
    udanych: int = Field(ge=0, le=1_000_000)

    @model_validator(mode="after")
    def _spojnosc(self):
        if self.do < self.od:
            raise ValueError("okno nie może kończyć się przed swoim początkiem")
        if self.udanych > self.sond:
            raise ValueError("udanych sond nie może być więcej niż wszystkich")
        return self


class OstatniaSonda(BaseModel):
    """Wynik ostatniej sondy - to on trafia na kartę celu w panelu."""

    model_config = ConfigDict(extra="forbid")

    kiedy: datetime
    dostepna: bool
    # Czy agent uznał awarie za potwierdzona (tyle nieudanych prób z rzędu,
    # ile ustawiono). Liczy to agent, bo to on zna kolejne próby - serwer
    # widzi wyłącznie podsumowania.
    potwierdzona_awaria: bool = False
    czas_ms: int | None = Field(default=None, ge=0, le=3_600_000)
    kod: int | None = Field(default=None, ge=100, le=599)
    adres: str | None = Field(default=None, max_length=64)
    blad: str | None = Field(default=None, max_length=500)


class StanTls(BaseModel):
    """Co agent zobaczył przy uścisku dłoni TLS.

    Obecność tego pola znaczy "TLS doszło do skutku". Jego brak znaczy, że
    do TLS w ogóle nie doszło - i wtedy serwer zostawia poprzednią ocenę
    łańcucha, zamiast ogłaszać, że certyfikat naprawił się sam.
    """

    model_config = ConfigDict(extra="forbid")

    odcisk: str = Field(max_length=95)
    # None znaczy "nie sprawdzano" (cel ma wyłączoną weryfikację łańcucha),
    # a nie "nie wiadomo".
    zaufany: bool | None = None
    blad: str | None = Field(default=None, max_length=500)
    # Cały certyfikat, wyłącznie gdy odcisk różni się od znanego serwerowi.
    # 32 kB starcza na certyfikat z łańcuchem pośrednim; więcej znaczy, że
    # ktoś próbuje przesłać coś innego niż certyfikat.
    pem: str | None = Field(default=None, max_length=32768)


class WpisCelu(BaseModel):
    """Wszystko, co agent ma do powiedzenia o jednym celu."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(max_length=36)
    okno: Okno | None = None
    przerwy: list[Przerwa] = Field(default_factory=list, max_length=MAKS_PRZERW)
    ostatnia_sonda: OstatniaSonda | None = None
    tls: StanTls | None = None


class RaportDostepnosci(BaseModel):
    """Cała przesyłka agenta."""

    model_config = ConfigDict(extra="forbid")

    protocol: int = MONITORING_PROTOCOL
    wyslano: datetime
    # Po co ten raport przyszedł. "okresowy" to podsumowanie kwadransa,
    # "zdarzenie" to awaria albo powrót zgłaszany natychmiast - i tylko
    # dlatego alarm nie czeka na koniec okresu.
    powod: str = Field(default="okresowy", max_length=16)
    cele: list[WpisCelu] = Field(default_factory=list, max_length=MAKS_CELOW)

    @model_validator(mode="after")
    def _znany_protokol(self):
        if self.protocol != MONITORING_PROTOCOL:
            raise ValueError(f"nieobsługiwana wersja protokołu monitorowania: {self.protocol}")
        if self.powod not in {"okresowy", "zdarzenie", "start"}:
            raise ValueError("powód musi być jednym z: okresowy, zdarzenie, start")
        return self


class OdpowiedzMonitorowania(BaseModel):
    przyjeto: int
    pominieto: int
    server_time: datetime
    interwal_raportu: int
