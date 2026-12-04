#!/usr/bin/env python3
"""Conector do Nagios (e Icinga 1, Naemon): lê o `status.dat` e diz o que mudou de estado.

É para o Nagios que não se quer mexer: nenhum comando de notificação a criar. Roda na
própria máquina do Nagios, pelo vigia-coletor:

    exec.1.name    = nagios
    exec.1.command = python3 /usr/share/vigia-coletor/conectores/nagios.py --status /var/nagios/status.dat --state /var/lib/vigia-coletor/nagios.json
    exec.1.source  = comando

Só conta o estado firme (`state_type=1`): o que o Nagios ainda está reconferindo não alerta.
O que está em manutenção programada ou já foi reconhecido não entra (`--with-acknowledged`
e `--with-downtime` mudam isso).
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import comum  # noqa: E402

# O estado de um serviço e de um host, como prioridade: crítico e fora do ar são os graves.
SERVICO = {1: "P3", 2: "P2", 3: "P4"}
HOST = {1: "P1", 2: "P2"}


def blocos(texto):
    """Os blocos `tipo { chave=valor ... }` do status.dat."""
    tipo, campos = None, {}
    for linha in texto.splitlines():
        linha = linha.strip()
        if tipo is None:
            if linha.endswith("{"):
                tipo, campos = linha[:-1].strip(), {}
        elif linha == "}":
            yield tipo, campos
            tipo = None
        elif "=" in linha:
            chave, valor = linha.split("=", 1)
            campos[chave] = valor


def ativos(texto, com_reconhecidos=False, com_manutencao=False):
    """Os problemas firmes de agora: identificador -> alerta."""
    fora = {}
    for tipo, c in blocos(texto):
        if tipo not in ("hoststatus", "servicestatus"):
            continue
        try:
            estado, firme = int(c.get("current_state", "0")), c.get("state_type", "1") == "1"
        except ValueError:
            continue
        if estado == 0 or not firme:
            continue
        if not com_reconhecidos and c.get("problem_has_been_acknowledged", "0") == "1":
            continue
        if not com_manutencao and c.get("scheduled_downtime_depth", "0") not in ("0", ""):
            continue
        host = c.get("host_name", "")
        if not host:
            continue
        if tipo == "hoststatus":
            chave, objeto, prioridade = "nagios-%s" % host, host, HOST.get(estado, "P2")
        else:
            servico = c.get("service_description", "")
            chave, objeto, prioridade = "nagios-%s-%s" % (host, servico), "%s/%s" % (host, servico), SERVICO.get(estado, "P3")
        fora[chave] = {"tool": "nagios", "priority": prioridade, "service": host, "scope": objeto, "title": "%s: %s" % (objeto, c.get("plugin_output", "").strip() or "problem")}
    return fora


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--status", required=True, help="o status.dat do Nagios")
    p.add_argument("--state", default="", help="onde lembrar o que já foi dito")
    p.add_argument("--every", type=int, default=30, help="segundos entre as leituras")
    p.add_argument("--with-acknowledged", action="store_true")
    p.add_argument("--with-downtime", action="store_true")
    p.add_argument("--once", action="store_true", help="lê uma vez e sai")
    a = p.parse_args(argv)

    def consultar():
        with open(a.status, encoding="utf-8", errors="replace") as f:
            return ativos(f.read(), a.with_acknowledged, a.with_downtime)

    comum.rodar(consultar, a.state, a.every, a.once)


if __name__ == "__main__":
    main()
