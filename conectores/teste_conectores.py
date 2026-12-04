#!/usr/bin/env python3
"""Os testes dos conectores em Python: `python3 conectores/teste_conectores.py`."""
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import comum  # noqa: E402
import nagios  # noqa: E402
import solarwinds  # noqa: E402

STATUS = """
info {
\tcreated=1796119200
\t}
hoststatus {
\thost_name=db-01
\tcurrent_state=1
\tstate_type=1
\tplugin_output=CRITICAL - Host Unreachable (10.0.0.9)
\tproblem_has_been_acknowledged=0
\tscheduled_downtime_depth=0
\t}
hoststatus {
\thost_name=web-01
\tcurrent_state=0
\tstate_type=1
\tplugin_output=PING OK
\t}
servicestatus {
\thost_name=web-01
\tservice_description=HTTP
\tcurrent_state=2
\tstate_type=1
\tplugin_output=HTTP CRITICAL: 503 = Service Unavailable
\tproblem_has_been_acknowledged=0
\tscheduled_downtime_depth=0
\t}
servicestatus {
\thost_name=web-01
\tservice_description=Load
\tcurrent_state=1
\tstate_type=0
\tplugin_output=WARNING - load average: 9.1
\t}
servicestatus {
\thost_name=web-01
\tservice_description=Disk
\tcurrent_state=1
\tstate_type=1
\tplugin_output=DISK WARNING
\tproblem_has_been_acknowledged=1
\tscheduled_downtime_depth=0
\t}
servicestatus {
\thost_name=web-02
\tservice_description=HTTP
\tcurrent_state=2
\tstate_type=1
\tplugin_output=down for maintenance
\tproblem_has_been_acknowledged=0
\tscheduled_downtime_depth=1
\t}
"""


class Comum(unittest.TestCase):
    def test_diz_so_o_que_mudou(self):
        a = {"x": {"priority": "P2", "title": "x"}, "y": {"priority": "P3", "title": "y"}}
        self.assertEqual([(m["monitor_id"], m["status"]) for m in comum.mudancas({}, a)], [("x", "triggered"), ("y", "triggered")])
        self.assertEqual(comum.mudancas(a, a), [])
        b = {"x": {"priority": "P1", "title": "x"}, "z": {"priority": "P3", "title": "z"}}
        self.assertEqual([(m["monitor_id"], m["status"], m["priority"]) for m in comum.mudancas(a, b)], [("x", "triggered", "P1"), ("z", "triggered", "P3"), ("y", "recovered", "P3")])

    def test_lembra_entre_execucoes_e_sobrevive_a_uma_consulta_que_falha(self):
        with tempfile.TemporaryDirectory() as d:
            estado = os.path.join(d, "e.json")
            respostas = [{"x": {"priority": "P2", "title": "x"}}, RuntimeError("fora do ar"), {}]

            def consultar():
                r = respostas.pop(0)
                if isinstance(r, Exception):
                    raise r
                return r

            saida = io.StringIO()
            comum.rodar(consultar, estado, 0, uma_vez=True, saida=saida)
            self.assertEqual(json.loads(saida.getvalue())["status"], "triggered")
            # a consulta que falha não diz nada, nem apaga o que se sabia
            saida = io.StringIO()
            comum.rodar(consultar, estado, 0, uma_vez=True, saida=saida)
            self.assertEqual(saida.getvalue(), "")
            self.assertEqual(list(comum.ler_estado(estado)), ["x"])
            # reiniciado, sabe que x existia, e avisa que voltou
            saida = io.StringIO()
            comum.rodar(consultar, estado, 0, uma_vez=True, saida=saida)
            self.assertEqual((json.loads(saida.getvalue())["monitor_id"], json.loads(saida.getvalue())["status"]), ("x", "recovered"))
            with open(estado, "w") as f:
                f.write("não é json")
            self.assertEqual(comum.ler_estado(estado), {})
            self.assertEqual(comum.ler_estado(""), {})


class Nagios(unittest.TestCase):
    def test_le_os_problemas_firmes(self):
        got = nagios.ativos(STATUS)
        self.assertEqual(sorted(got), ["nagios-db-01", "nagios-web-01-HTTP"])
        self.assertEqual(got["nagios-db-01"], {"tool": "nagios", "priority": "P1", "service": "db-01", "scope": "db-01", "title": "db-01: CRITICAL - Host Unreachable (10.0.0.9)"})
        # o valor pode ter um sinal de igual
        self.assertEqual(got["nagios-web-01-HTTP"]["title"], "web-01/HTTP: HTTP CRITICAL: 503 = Service Unavailable")
        self.assertEqual(got["nagios-web-01-HTTP"]["priority"], "P2")
        self.assertIn("nagios-web-01-Disk", nagios.ativos(STATUS, com_reconhecidos=True))
        self.assertIn("nagios-web-02-HTTP", nagios.ativos(STATUS, com_manutencao=True))
        self.assertEqual(nagios.ativos("lixo { sem fim"), {})

    def test_roda_do_arquivo_ao_evento(self):
        with tempfile.TemporaryDirectory() as d:
            status, estado = os.path.join(d, "status.dat"), os.path.join(d, "e.json")
            with open(status, "w") as f:
                f.write(STATUS)
            antes, sys.stdout = sys.stdout, io.StringIO()
            try:
                nagios.main(["--status", status, "--state", estado, "--once"])
                primeira = sys.stdout.getvalue()
                with open(status, "w") as f:
                    f.write(STATUS.replace("host_name=db-01\n\tcurrent_state=1", "host_name=db-01\n\tcurrent_state=0"))
                sys.stdout = io.StringIO()
                nagios.main(["--status", status, "--state", estado, "--once"])
                segunda = sys.stdout.getvalue()
            finally:
                sys.stdout = antes
            self.assertEqual(len(primeira.splitlines()), 2)
            volta = json.loads(segunda)
            self.assertEqual((volta["monitor_id"], volta["status"], volta["tool"]), ("nagios-db-01", "recovered", "nagios"))


class Orion(BaseHTTPRequestHandler):
    visto = []

    def do_POST(self):
        corpo = self.rfile.read(int(self.headers["Content-Length"]))
        Orion.visto.append((self.path, self.headers["Authorization"], json.loads(corpo)["query"]))
        resposta = json.dumps({"results": [
            {"AlertActiveID": 9, "AlertObjectID": 77, "TriggeredMessage": "Node sw-core-01 is Down", "Acknowledged": None, "EntityCaption": "sw-core-01", "RelatedNodeCaption": "sw-core-01", "Name": "Node is down", "Severity": 2},
            {"AlertActiveID": 10, "AlertObjectID": 78, "TriggeredMessage": "", "Acknowledged": True, "EntityCaption": "Gi0/1", "RelatedNodeCaption": "sw-02", "Name": "Interface down", "Severity": 1},
        ]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(resposta)))
        self.end_headers()
        self.wfile.write(resposta)

    def log_message(self, *_):
        pass


class SolarWinds(unittest.TestCase):
    def test_pergunta_a_swis_e_le_os_ativos(self):
        servidor = HTTPServer(("127.0.0.1", 0), Orion)
        threading.Thread(target=servidor.serve_forever, daemon=True).start()
        try:
            linhas = solarwinds.perguntar("http://127.0.0.1:%d/" % servidor.server_port, "leitor", "s3nha")
        finally:
            servidor.shutdown()
        caminho, autorizacao, consulta = Orion.visto[0]
        self.assertEqual(caminho, "/SolarWinds/InformationService/v3/Json/Query")
        self.assertEqual(autorizacao, "Basic bGVpdG9yOnMzbmhh")
        self.assertIn("FROM Orion.AlertActive", consulta)
        got = solarwinds.ativos(linhas)
        self.assertEqual(got, {"solarwinds-77": {"tool": "solarwinds", "priority": "P1", "service": "sw-core-01", "scope": "sw-core-01", "title": "Node sw-core-01 is Down"}})
        todos = solarwinds.ativos(linhas, com_reconhecidos=True)
        self.assertEqual(todos["solarwinds-78"], {"tool": "solarwinds", "priority": "P3", "service": "sw-02", "scope": "Gi0/1", "title": "Interface down: Gi0/1"})


if __name__ == "__main__":
    unittest.main()
