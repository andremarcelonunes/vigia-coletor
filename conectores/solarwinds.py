#!/usr/bin/env python3
"""Conector do SolarWinds Orion: pergunta à API (SWIS) quais alertas estão ativos.

É para o Orion em que não se quer criar uma ação de alerta em cada regra. Roda em qualquer
máquina que alcance o servidor do Orion, pelo vigia-coletor:

    exec.1.name    = solarwinds
    exec.1.command = python3 /usr/share/vigia-coletor/conectores/solarwinds.py --url https://orion.empresa.com:17774 --state /var/lib/vigia-coletor/solarwinds.json
    exec.1.source  = comando

O usuário e a senha vêm do ambiente (`SOLARWINDS_USER`, `SOLARWINDS_PASSWORD`), e não da
linha de comando, que qualquer um na máquina vê. Um usuário só de leitura basta.

Escrito a partir da documentação da SWIS; não foi rodado contra um Orion de verdade.
"""
import argparse
import base64
import json
import os
import ssl
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import comum  # noqa: E402

CONSULTA = (
    "SELECT aa.AlertActiveID, aa.TriggeredMessage, aa.Acknowledged, ao.AlertObjectID, ao.EntityCaption, "
    "ao.RelatedNodeCaption, ac.Name, ac.Severity FROM Orion.AlertActive aa "
    "JOIN Orion.AlertObjects ao ON aa.AlertObjectID = ao.AlertObjectID "
    "JOIN Orion.AlertConfigurations ac ON ao.AlertID = ac.AlertID"
)
# A gravidade de uma regra do Orion: 0 informação, 1 aviso, 2 crítico, 3 sério, 4 notícia.
GRAVIDADE = {0: "P4", 1: "P3", 2: "P1", 3: "P2", 4: "P5"}


def ativos(linhas, com_reconhecidos=False):
    fora = {}
    for r in linhas:
        if r.get("Acknowledged") and not com_reconhecidos:
            continue
        objeto = r.get("EntityCaption") or ""
        no = r.get("RelatedNodeCaption") or objeto
        fora["solarwinds-%s" % r.get("AlertObjectID")] = {
            "tool": "solarwinds",
            "priority": GRAVIDADE.get(r.get("Severity"), "P3"),
            "service": no,
            "scope": objeto,
            "title": (r.get("TriggeredMessage") or "").strip() or "%s: %s" % (r.get("Name") or "alert", objeto),
        }
    return fora


def perguntar(url, usuario, senha, conferir=True, autoridades=None, prazo=30):
    contexto = ssl.create_default_context(cafile=autoridades)
    if not conferir:
        contexto.check_hostname = False
        contexto.verify_mode = ssl.CERT_NONE
    pedido = urllib.request.Request(
        url.rstrip("/") + "/SolarWinds/InformationService/v3/Json/Query",
        data=json.dumps({"query": CONSULTA}).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(("%s:%s" % (usuario, senha)).encode()).decode()},
    )
    with urllib.request.urlopen(pedido, timeout=prazo, context=contexto if url.lower().startswith("https") else None) as resposta:
        return json.load(resposta).get("results", [])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", required=True, help="o servidor do Orion, com a porta da SWIS (17774)")
    p.add_argument("--state", default="")
    p.add_argument("--every", type=int, default=60)
    p.add_argument("--ca-file", default=None, help="as autoridades do certificado do Orion, se for da casa")
    p.add_argument("--insecure", action="store_true", help="não confere o certificado do Orion (o padrão dele é autoassinado)")
    p.add_argument("--with-acknowledged", action="store_true")
    p.add_argument("--once", action="store_true")
    a = p.parse_args(argv)
    usuario, senha = os.environ.get("SOLARWINDS_USER", ""), os.environ.get("SOLARWINDS_PASSWORD", "")
    if not usuario:
        sys.exit("diga o usuário e a senha em SOLARWINDS_USER e SOLARWINDS_PASSWORD")
    comum.rodar(lambda: ativos(perguntar(a.url, usuario, senha, not a.insecure, a.ca_file), a.with_acknowledged), a.state, a.every, a.once)


if __name__ == "__main__":
    main()
