# vigia-coletor

Recebe **syslog** e **traps SNMP** na rede do cliente e os envia ao vigia por HTTPS.
É para o que não sabe fazer um pedido HTTP: roteador, switch, firewall, nobreak, storage.

Um binário só, de 1,2 MB, sem dependências para instalar. Em repouso usa cerca de 2,5 MB
de memória. Só faz conexões de saída: não é preciso abrir porta no firewall para o vigia
chegar à rede do cliente.

## Como funciona

```
equipamentos ──syslog/UDP,TCP──┐
             ──traps SNMP/UDP──┤ coletor ──fila em disco──HTTPS──► vigia  POST /in/syslog
                                                                          POST /in/snmp
```

- **Nada se perde com o vigia fora do ar.** Cada evento é gravado numa fila em disco antes
  de ser enviado, e só sai dela quando o vigia o aceita. Se o coletor cair, retoma de onde
  parou.
- **A fila tem teto** (`queue.max_mb`). Cheia, larga o mais antigo e conta o que largou, em
  vez de encher o disco.
- **Cada entrada usa a chave da sua fonte** no vigia, e tem fila e envio próprios.
- **A comunidade SNMP não é enviada adiante**: é uma senha.

## Usar

```sh
vigia-coletor --config /etc/vigia-coletor.conf --check   # confere a configuração
vigia-coletor --config /etc/vigia-coletor.conf           # fica no ar
```

O arquivo de configuração está em [`coletor.exemplo.conf`](coletor.exemplo.conf). De minuto
em minuto o coletor escreve uma linha com o que recebeu, enviou, filtrou e tem na fila.

## O que lê

| Entrada | O que entende |
|---|---|
| Syslog UDP e TCP | RFC 3164 (o antigo) e RFC 5424; em TCP, mensagens por linha ou contadas. O que não segue nenhum formato vai com o texto inteiro |
| SNMP | traps v1 e v2c, e INFORM (respondido). As notificações padrão (`linkDown`, `linkUp`, `coldStart`...) vão com nome, e `linkUp` vai como a volta de `linkDown` |

## Limites

- **SNMP v3 não é lido.** Exige criptografia e cadastro de usuários; fica para depois.
- **Syslog sobre TLS não é aceito na entrada.** O coletor fica na rede dos equipamentos.
- **UDP não tem garantia.** Medido nesta máquina, em laço local: 50 mil mensagens por
  segundo, sustentadas, sem perda. Numa rajada de 330 mil por segundo, um terço se perdeu
  no buffer do sistema antes de o coletor ler.
- **Um instante sem ano** (o do syslog antigo) não é usado: vale a hora de chegada.
- Não foi testado contra equipamentos de verdade, só contra pacotes montados nos testes.

## Desenvolver

```sh
cargo test              # unidade e ponta a ponta (um vigia de mentira, pacotes de verdade)
cargo build --release
```

As camadas apontam para dentro, como no vigia: `syslog`, `snmp`, `json` e `event` não
conhecem rede nem disco; `sink` é a porta de saída e `spool` a fila; `run` junta tudo; só
`main` sabe que o destino é HTTP. A única dependência é o cliente HTTP com TLS (`ureq`).
