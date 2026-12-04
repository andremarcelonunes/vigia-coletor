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
| Traps SNMP | v1, v2c e **v3** (com autenticação MD5, SHA-1 e SHA-2, e cifra DES e AES), e INFORM v1, v2c e **v3** (respondidos). As notificações padrão (`linkDown`, `linkUp`, `coldStart`...) vão com nome, e `linkUp` vai como a volta de `linkDown`. As de fabricante ganham nome pelas MIBs de um diretório (`snmp.mibs_dir`) ou por um arquivo seu (`snmp.names_file`) |
| E-mail (SMTP) | Recebe a mensagem de quem só avisa por e-mail, lê assunto e corpo (texto, base64, quoted-printable, partes) e tira do assunto se é a ida ou a volta |
| Arquivos de log | Acompanha arquivos, segue a rotação, retoma de onde parou, e envia só as linhas com as palavras pedidas |
| Saída de um comando | Roda um comando e transforma cada linha que ele escreve num evento: é como entram o **log de eventos do Windows** (`packaging/eventos-windows.ps1`), o **journal do systemd** (`journalctl -f -o json`) e um script seu que busca numa ferramenta sem webhook |
| Syslog e e-mail sob TLS | Com o certificado do coletor: syslog em `syslog.tls` e `STARTTLS` no e-mail |
| Sinal de vida | A cada minuto diz ao vigia que está no ar, com os contadores; se faltar, o vigia avisa |

Sai por HTTPS, por um proxy HTTP (`proxy`) se preciso, e aceita o certificado de uma
autoridade da casa (`ca_file`), além das públicas.

## Instalar

- **Linux:** `packaging/vigia-coletor.service` é a unidade do systemd, com o usuário próprio
  e só a permissão de abrir portas baixas.
- **Docker:** `packaging/Dockerfile` gera uma imagem só com o binário.
- **Windows:** `packaging/instalar-windows.ps1` instala o coletor como serviço do sistema
  (`--service`), com reinício automático; a rotina de build o instala, roda e para num
  Windows de verdade a cada mudança.

## Gerido pelo vigia

Com `collector.key` no arquivo da máquina, o coletor passa a ser gerido de longe: de tempos
em tempos (`collector.every`, 30 s) ele se apresenta ao vigia, diz como está, e recebe o que
deve fazer. As entradas são então escritas na tela do vigia, em versões, e o arquivo da
máquina fica com quatro linhas:

```
vigia = https://vigia.empresa.com/api
name = dc-sp
dir = /var/lib/vigia-coletor
collector.key_file = /etc/vigia-coletor.key
```

- **O coletor só abre conexões de saída.** O vigia nunca o chama: a versão nova é aplicada na
  apresentação seguinte.
- **Uma chave só.** A chave do coletor serve para ele se apresentar e para enviar os eventos
  das fontes que o vigia lhe deu; as entradas não precisam de chave própria.
- **O que é da máquina não é aceito de longe**: `vigia`, `name`, `dir`, `log`, `proxy`,
  `ca_file` e `collector.*`. O vigia recusa ao gravar, e o coletor recusa de novo ao receber.
- **Ler arquivos e rodar comandos só onde a máquina deixou.** Por padrão, uma configuração
  vinda de longe com `file.*`, `*_file`, `snmp.mibs_dir` ou `exec.*` é recusada. Quem
  administra a máquina libera com `collector.allow = file`, `exec` ou os dois. Liberar `exec`
  é dar a quem escreve no vigia o poder de rodar comandos nessa máquina.
- **Uma versão que não serve não derruba o coletor.** Se não se lê, se a máquina não a
  aceita ou se a porta está ocupada, ele continua com o que rodava, diz o motivo ao vigia
  (aparece na tela) e não tenta de novo até vir outra versão.
- **Sem o vigia, segue com o que ouviu por último**, guardado em `dir/remote.conf`, inclusive
  depois de reiniciar.
- As entradas do arquivo da máquina, se houver, valem só até a primeira versão chegar.
  `snmp.names_file` e `snmp.mibs_dir` da máquina continuam valendo.

## Limites

- **A troca de configuração para e sobe as entradas.** A fila em disco não se perde, mas o
  que chegar por UDP durante a troca (uma fração de segundo) se perde.
- **A configuração guardada no vigia e em `dir/remote.conf` fica em texto**, com as senhas
  de SNMP que tiver. No vigia, só quem pode alterar a lê.
- **A gestão de longe não atualiza o programa**, só a configuração. Foi testada com um
  coletor e um vigia de verdade nesta máquina; não com muitos coletores, nem através de um
  proxy.

- **Os testes rodam em Linux, Windows e macOS** a cada mudança (`.github/workflows/ci.yml`), e
  uma etiqueta de versão publica os binários. Fora dos testes, o coletor só foi posto no ar
  em macOS: em Linux e Windows ele ainda não rodou como serviço, com equipamentos de verdade.
- **INFORM de SNMP v3:** o coletor é a autoridade, com identificador próprio (guardado em `dir/snmp.engine`) e relógio. Quem manda pergunta antes quem ele é; um INFORM assinado com o relógio fora de 150 s é recusado e corrigido. Testado contra o `snmpinform` do net-snmp, não contra equipamentos.
- **Uma trap de SNMP v3 não é protegida contra repetição**: numa trap quem manda é a autoridade do relógio, e o coletor não tem como conferi-lo. Uma trap capturada na rede pode ser reenviada. Um INFORM v3 assinado é protegido.
- **AES-192 e AES-256 só com SHA-224 ou maior.** As extensões que esticam a chave de um resumo curto não são padrão e não foram feitas.
- **A leitura de MIBs é parcial.** Com `snmp.mibs_dir`, o coletor tira dos arquivos de MIB o nome e o lugar de cada notificação. Não é um compilador: não lê tipos nem descrições. Se a ida ou a volta é adivinhada pelo nome (`...Down`/`...Up`, `...Failed`/`...Ok`); onde o palpite erra, o arquivo de nomes (`snmp.names_file`) corrige.
- **O log de eventos do Windows e o journal entram por um comando**, não pela API do sistema: o coletor roda um script (ou o `journalctl`) e lê a saída. Funciona, mas depende do PowerShell ou do `journalctl` na máquina, e o script do Windows consulta o log a cada poucos segundos, em vez de ser avisado.
- **Para buscar numa ferramenta sem webhook** (vCenter, SCOM) é preciso escrever o script que busca: o coletor só roda o comando e lê a saída.
- **TLS na entrada:** com `tls.cert_file` e `tls.key_file`, o syslog é aceito sob TLS em `syslog.tls` (RFC 5425) e o e-mail aceita `STARTTLS`. O coletor mostra o certificado e não pede o de quem manda; não há senha de SMTP nem a porta de TLS direto (465). A chave é RSA, ECDSA ou Ed25519, sem senha. Testado contra o `openssl s_client` e o `smtplib` do Python.
- **O proxy foi testado com um proxy de mentira, em HTTP.** O túnel para HTTPS e o
  certificado da casa não foram testados contra um proxy ou um servidor de verdade.
- **UDP não tem garantia.** Medido nesta máquina, em laço local: 50 mil mensagens por
  segundo, sustentadas, sem perda. Numa rajada de 330 mil por segundo, um terço se perdeu
  no buffer do sistema antes de o coletor ler.
- Não foi testado contra equipamentos de verdade. O SNMP (v2c e v3) foi testado contra o
  `snmptrap` do net-snmp, e o e-mail contra a biblioteca SMTP do Python; o resto, contra
  pacotes montados nos testes.

## Desenvolver

```sh
cargo test              # unidade e ponta a ponta (um vigia de mentira, pacotes de verdade)
cargo build --release
```

As camadas apontam para dentro, como no vigia: `syslog`, `snmp`, `json` e `event` não
conhecem rede nem disco; `sink` é a porta de saída e `spool` a fila; `run` junta tudo; só
`main` sabe que o destino é HTTP. As dependências são o cliente HTTP (`ureq`) e as bibliotecas de TLS que ele já usa.
