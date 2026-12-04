"""O que os conectores em Python têm em comum: lembrar o que já foi dito, e dizer só o que mudou.

Um conector consulta uma ferramenta de tempos em tempos e escreve, na saída, uma linha de
JSON por alerta que **mudou**: `triggered` quando aparece, `recovered` quando some. O
vigia-coletor roda o conector (`exec.N.command`) e envia cada linha à fonte `comando`.

O estado fica num arquivo: reiniciado, o conector não repete o que já disse, e avisa a
recuperação do que sumiu enquanto ele estava fora.
"""
import json
import os
import sys
import time


def ler_estado(caminho):
    """Os alertas ativos na última consulta: identificador -> o que foi dito dele."""
    if not caminho:
        return {}
    try:
        with open(caminho, encoding="utf-8") as f:
            lido = json.load(f)
        return lido if isinstance(lido, dict) else {}
    except (OSError, ValueError):
        return {}


def gravar_estado(caminho, estado):
    if not caminho:
        return
    ao_lado = caminho + ".novo"
    with open(ao_lado, "w", encoding="utf-8") as f:
        json.dump(estado, f, ensure_ascii=False)
    os.replace(ao_lado, caminho)


def mudancas(antes, agora):
    """As linhas a escrever: o que apareceu, o que mudou de gravidade, e o que sumiu.

    `antes` e `agora` são identificador -> alerta (um dicionário com `priority`, `title`...).
    """
    linhas = []
    for chave, alerta in agora.items():
        anterior = antes.get(chave)
        if anterior is None or anterior.get("priority") != alerta.get("priority"):
            linhas.append(dict(alerta, monitor_id=chave, status="triggered"))
    for chave, alerta in antes.items():
        if chave not in agora:
            linhas.append(dict(alerta, monitor_id=chave, status="recovered"))
    return linhas


def rodar(consultar, estado_em, a_cada, uma_vez=False, saida=None, dormir=time.sleep):
    """Consulta para sempre, escrevendo o que mudou. Uma consulta que falha não apaga nada:
    é dita no erro padrão, e a próxima recomeça de onde a última boa parou."""
    saida = saida or sys.stdout
    antes = ler_estado(estado_em)
    while True:
        try:
            agora = consultar()
        except Exception as e:  # a ferramenta fora do ar não derruba o conector
            print("a consulta falhou: %s" % e, file=sys.stderr, flush=True)
            agora = None
        if agora is not None:
            for linha in mudancas(antes, agora):
                saida.write(json.dumps(linha, ensure_ascii=False) + "\n")
            saida.flush()
            gravar_estado(estado_em, agora)
            antes = agora
        if uma_vez:
            return
        dormir(a_cada)
