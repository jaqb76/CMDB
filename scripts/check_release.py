"""PR-safe end-to-end check of real artifacts with a throwaway test key.

No GitHub writes or production key. The test signature is never published.
"""
import argparse
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from publish_agent import prepare, podpis_wydania, require_agent_accepts
from cmdb_server.release_manifest import key_id
from cmdb_server.services import architektura, pakiet

parser = argparse.ArgumentParser()
parser.add_argument("directory", type=Path)
parser.add_argument("--version", required=True)
args = parser.parse_args()
# Bez klucza wydawcy agent odrzucalby kazda nastepna aktualizacje. Sprawdzamy to
# juz w PR, bo sam publikator odmowi dopiero po scaleniu.
if not podpis_wydania.KLUCZE_WYDAWCY:
    raise SystemExit("KLUCZE_WYDAWCY in agent/cmdb_agent/podpis_wydania.py is empty: "
                     "add the public key from CMDB_RELEASE_PUBLIC_KEYS before releasing")
throwaway = Ed25519PrivateKey.generate()
key = base64.b64encode(throwaway.private_bytes_raw()).decode()
payload, files = prepare(args.directory, args.version, "jaqb76/CMDB",
    "refs/heads/main", "a" * 40, 1, key)
# Wydanie moze dotyczyc jednego systemu - sprawdzamy to, co faktycznie
# zbudowano, ale kazdy obecny plik sprawdzamy tak samo scisle jak dotad.
systemy = {artifact["os"] for artifact in payload["artifacts"]}
if "windows" in systemy:
    assert architektura.wykryj_z_pliku(args.directory / "cmdb-agent.exe") == "x86_64"
    assert architektura.podsystem_pe(args.directory / "cmdb-agent.exe") == architektura.PE_GUI
if "linux" in systemy:
    assert pakiet.sprawdz_paczke(args.directory / "cmdb-agent-zrodla.tar.gz") == args.version
# Ten sam kod, ktorym agent sprawdza aktualizacje, na prawdziwym manifescie.
public = throwaway.public_key().public_bytes_raw()
podpis_wydania.KLUCZE_WYDAWCY = {key_id(public): base64.b64encode(public).decode()}
require_agent_accepts(payload, json.loads((args.directory / "cmdb-release.json").read_text(encoding="utf-8")))
assert systemy and payload["changelog"] and payload["schema"] == 2
(args.directory / "cmdb-release.json").unlink()  # throwaway signature must not enter publication
print("RELEASE_CHECK_OK: " + ", ".join(sorted(systemy))
      + "; one version, signed manifest verified; no publication")
