# vigia-coletor

Recebe **syslog**, **traps SNMP**, **e-mail** e **linhas de arquivos de log** na rede do cliente
e os envia ao vigia por HTTPS. É para o que não sabe fazer um pedido HTTP: roteador, switch,
firewall, nobreak, storage, e a ferramenta que só avisa por e-mail.

Um binário só, de 1,3 MB, sem dependências para instalar. Em repouso usa cerca de 2,5 MB
de memória. Só faz conexões de saída: não é preciso abrir porta no firewall para o vigia
chegar à rede do cliente.

## Como funciona

```
equipamentos ──syslog/UDP,TCP──┐                                          POST /in/syslog
             ──traps SNMP/UDP──┤                                          POST /in/snmp
ferramentas  ──e-mail/SMTP─────┤ coletor ──fila em disco──HTTPS──► vigia  POST /in/email
arquivos     ──linhas novas────┘                                          POST /in/arquivo
                                 └──────── sinal de vida ────────────────► POST /in/coletor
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
| Traps SNMP | v1 e v2c, e INFORM (respondido). As notificações padrão (`linkDown`, `linkUp`, `coldStart`...) vão com nome, e `linkUp` vai como a volta de `linkDown`. As de fabricante ganham nome por um arquivo seu (`snmp.names_file`) |
| E-mail (SMTP) | Recebe a mensagem de quem só avisa por e-mail, lê assunto e corpo (texto, base64, quoted-printable, partes) e tira do assunto se é a ida ou a volta |
| Arquivos de log | Acompanha arquivos, segue a rotação, retoma de onde parou, e envia só as linhas com as palavras pedidas |
| Sinal de vida | A cada minuto diz ao vigia que está no ar, com os contadores; se faltar, o vigia avisa |

Sai por HTTPS, por um proxy HTTP (`proxy`) se preciso, e aceita o certificado de uma
autoridade da casa (`ca_file`), além das públicas.

## Instalar

- **Linux:** `packaging/vigia-coletor.service` é a unidade do systemd, com o usuário próprio
  e só a permissão de abrir portas baixas.
- **Docker:** `packaging/Dockerfile` gera uma imagem só com o binário.
- **Windows:** o binário roda, mas ainda não se registra como serviço do Windows; por ora,
  use o Agendador de Tarefas ou um invólucro de serviço.

## Limites

- **Só foi compilado e executado em macOS (Apple Silicon).** O código foi conferido pelo
  compilador para Linux x86-64, Linux ARM64 e Windows, menos a parte de TLS, que pede o
  compilador C de cada sistema. `.github/workflows/ci.yml` testa nos três e publica os
  binários numa etiqueta de versão, mas ainda não rodou: o repositório não está no GitHub.
- **SNMP v3 não é lido.** Exige criptografia e cadastro de usuários.
- **O coletor não lê MIBs.** Os nomes das traps de fabricante vêm de um arquivo que você escreve.
- **Log de eventos do Windows não é lido**, nem o journal do systemd: só arquivos de texto.
- **Não busca nada por conta própria** em ferramentas sem webhook (vCenter, SCOM).
- **Syslog sobre TLS e SMTP com TLS ou senha não são aceitos na entrada.** O coletor fica na
  rede de quem manda.
- **O proxy foi testado com um proxy de mentira, em HTTP.** O túnel para HTTPS e o
  certificado da casa não foram testados contra um proxy ou um servidor de verdade.
- **UDP não tem garantia.** Medido nesta máquina, em laço local: 50 mil mensagens por
  segundo, sustentadas, sem perda. Numa rajada de 330 mil por segundo, um terço se perdeu
  no buffer do sistema antes de o coletor ler.
- Não foi testado contra equipamentos de verdade: só contra pacotes montados nos testes e,
  para o e-mail, contra a biblioteca SMTP do Python.

## Desenvolver

```sh
cargo test              # unidade e ponta a ponta (um vigia de mentira, pacotes de verdade)
cargo build --release
```

As camadas apontam para dentro, como no vigia: `syslog`, `snmp`, `json` e `event` não
conhecem rede nem disco; `sink` é a porta de saída e `spool` a fila; `run` junta tudo; só
`main` sabe que o destino é HTTP. As dependências são o cliente HTTP (`ureq`) e as bibliotecas de TLS que ele já usa.
