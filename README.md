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
vigia-coletor --config /etc/vigia-coletor.conf --check   # confere a configuração (pela versão baixada que vai rodar, se há uma)
vigia-coletor --config /etc/vigia-coletor.conf           # fica no ar
vigia-coletor --verify-signature arquivo arquivo.sig [--config ...]   # confere a assinatura Ed25519 (crua ou base64) com a chave de lançamento, lendo aos poucos
```

O arquivo de configuração está em [`coletor.exemplo.conf`](coletor.exemplo.conf). De minuto
em minuto o coletor escreve uma linha com o que recebeu, enviou, filtrou e tem na fila.

## O que lê

| Entrada | O que entende |
|---|---|
| Syslog UDP e TCP | RFC 3164 (o antigo) e RFC 5424; em TCP, mensagens por linha ou contadas. O que não segue nenhum formato vai com o texto inteiro |
| Traps SNMP | v1, v2c e **v3** (com autenticação MD5, SHA-1 e SHA-2, e cifra DES e AES), e INFORM v1, v2c e **v3** (respondidos). As notificações padrão (`linkDown`, `linkUp`, `coldStart`...) vão com nome, e `linkUp` vai como a volta de `linkDown`. Com as MIBs de um diretório (`snmp.mibs_dir`), as de fabricante ganham nome, e as variáveis vão também pelo nome, com os números trocados pelo que querem dizer (`ifOperStatus.7: down`). Um arquivo seu (`snmp.names_file`) corrige o que for preciso |
| E-mail (SMTP) | Recebe a mensagem de quem só avisa por e-mail, lê assunto e corpo (texto, base64, quoted-printable, partes) e tira do assunto se é a ida ou a volta |
| Arquivos de log | Acompanha arquivos, segue a rotação, retoma de onde parou, e envia só as linhas com as palavras pedidas |
| Log de eventos do Windows | Pela API do sistema (`winlog.channels = System, Application`): avisado a cada evento, com um marcador em disco para não perder nem repetir ao reiniciar |
| Saída de um comando | Roda um comando e transforma cada linha que ele escreve num evento: é como entram o **journal do systemd** (`journalctl -f -o json --cursor-file=...`), os **conectores prontos** e um script seu |
| Conectores prontos | Em `conectores/`: **VMware vCenter**, **Microsoft SCOM**, **SolarWinds Orion** e **Nagios**. Cada um pergunta o que está disparado e diz só o que mudou |
| Syslog e e-mail sob TLS | Com o certificado do coletor: syslog em `syslog.tls` e `STARTTLS` no e-mail |
| Kubernetes | De dentro do cluster: os nós, os pods, as cargas e os avisos como fatos, e as linhas de log dos pods pedidos (ver [Kubernetes](#kubernetes)) |
| Verificações sintéticas | De dentro da filial: um site (status, texto, certificado), uma porta TCP, um certificado TLS, o DNS, o ping, o SMTP, o IMAP, o POP3 e os bancos de dados (Postgres, Redis, MongoDB, MySQL, MinIO; os do Docker achados sozinhos), cada um no seu ritmo, como fatos `check.result` (ver [Verificações sintéticas](#verificações-sintéticas)) |
| Sinal de vida | A cada minuto diz ao vigia que está no ar, com os contadores; se faltar, o vigia avisa |

O que isso dá para capturar na prática, em cada setor (bancos, telecom, varejo, saúde,
indústria, energia, data centers), e o que fica de fora: [docs/cobertura.md](docs/cobertura.md).

Sai por HTTPS, por um proxy HTTP (`proxy`) se preciso, e aceita o certificado de uma
autoridade da casa (`ca_file`), além das públicas.

## O que ele pergunta

Além de escutar, o coletor pergunta, onde está, o que uma filial tem a dizer: tudo se liga na
tela do coletor e vai para a fonte `observacao` do vigia, só para as regras.

- `snmp_poll.1.target`, `.community` (ou `.credentials_file`, um `snmp.conf` com
  `defCommunity`), `.every`: o roteador ou o switch por SNMP v2c, só leitura — identidade,
  tempo no ar e cada interface com estado, tráfego, erros e descartes, com as taxas entre
  duas leituras. Um equipamento por número: `snmp_poll.2.target`, e assim por diante.
  `snmp_poll.1.wan = inf.4094, inf.4093` marca as interfaces que são links de internet
  (`role = wan` no fato) e `snmp_poll.1.names = inf.4094=WAN1 Vivo, inf.4093=WAN2 Claro` dá a
  elas o nome pelo qual as pessoas as conhecem (`interface`; o do equipamento fica em `ifname`).
- `host_metrics.every`: a máquina em que roda, no fato `host.metrics` — `cpu_percent`,
  `memory_used_percent`, `disk_used_percent`, `uptime_seconds`, `load_1m` e `load_5m`
  (`/proc/loadavg`; no macOS o `vm.loadavg`), `temperature_c` (a primeira zona térmica do
  Linux; no macOS fica de fora), `top_processes` (até 5 `{name, cpu_percent, memory_mb}`, pelo
  `ps`), `disk_free_gb` (da raiz), `swap_used_percent` (quando há troca),
  `swap_total_bytes` e `swap_used_bytes` (inteiros, em bytes; `SwapTotal`/`SwapFree` de
  `/proc/meminfo`, no macOS o `vm.swapusage`) e `failed_services_count`. Linux, macOS e
  Windows (abaixo). No macOS o `memory_used_percent` conta o cache de arquivos como usado
  (passa de 90% numa máquina sã) e a troca cresce em arquivos conforme precisa, então o sinal de
  aperto é `memory_pressure_free_percent` (inteiro de 0 a 100, também em `metrics`): o
  `kern.memorystatus_level`, a porcentagem da memória que o núcleo tem por livre — quanto mais
  baixo, mais pressão. Só no macOS; o que não se lê fica de fora.
- `host_inventory.every`: a ficha da máquina, no fato `host.inventory`, ao subir e de hora em
  hora (por omissão; `0` desliga). Vem com `host_metrics.*`, para a mesma fonte e com a mesma
  chave, a menos que `host_inventory.source` e `.key` digam outras; diz-se de longe como elas.
  Leva `os` (`PRETTY_NAME` de `/etc/os-release`; `sw_vers` no macOS), `kernel`, `arch`,
  `hostname`, `cpu_model`, `cpu_cores`, `memory_total_mb`, `disks` (`{mount, device, fs,
  total_gb, used_percent, smart_health}`, com `smart_health` `ok`, `failing` ou `unknown` pelo
  `smartctl -H` quando ele existe e roda sem pedir privilégio), `interfaces` (`{name, ips,
  mac}`), `boot_time` e `rebooted` (verdade quando ligou depois do que a ficha anterior viu,
  guardado em `<dir>/host-inventory.json`; um minuto de folga para o relógio), `printers`
  (`{name, state, default}` do `lpstat -p -d`), `failed_services` (`systemctl --failed` no
  Linux; no macOS, o que o `launchctl list` mostra parado com erro, fora os da Apple),
  `logged_users` (do `who`) e `battery` (`{percent, charging}`, quando há uma). O que não se
  lê fica de fora, sem derrubar o fato; cada comando tem 5 s. GB são de 2^30 bytes, como o
  `df -h`. Linux, macOS e Windows.
- **No Windows**, as medidas e a ficha vêm do CIM, numa chamada só do PowerShell por ciclo
  (`-EncodedCommand`, a saída em JSON), com 20 s de prazo: passado ele, o PowerShell é morto e
  o fato sai sem o que ele diria. Nas medidas: `cpu_percent` (o `LoadPercentage` dos
  processadores, na média), `memory_used_percent`, `disk_used_percent` e `disk_free_gb` (do
  disco do sistema), `uptime_seconds`, `top_processes` (pela diferença do tempo de processador
  entre dois ciclos, em % de um núcleo como o `ps`; o primeiro ciclo não tem),
  `swap_used_percent` (o arquivo de paginação) e `failed_services_count`; a carga não existe
  no Windows e fica de fora. Um serviço falhou quando é automático, não está rodando e não
  parou bem (código de saída diferente de 0; os de início atrasado que ainda não subiram, 1077,
  ficam de fora). Na ficha, os mesmos campos: `os` (o nome e a versão, `23H2`), `kernel`
  (`Windows NT 10.0.22631.4602`), `arch`, `disks` por letra (`mount` `C:`, `device`
  `\\.\PhysicalDrive0`, `smart_health` pelo `HealthStatus` do disco físico), `interfaces`
  (o nome que a pessoa vê, `Wi-Fi`), `printers` (`{name, state, default, shared, port, driver,
  connection, jobs}`, com `state` `idle`, `printing`, `warmup`, `offline`, `paused`,
  `paper_out`, `jammed`, `error`, `other` ou `unknown`), `logged_users` (`query user` e o
  usuário do console) e `battery`; e o que só o Windows tem: `antivirus` (`[{name, enabled,
  up_to_date}]`, da Central de Segurança; não existe no Windows Server), `defender`
  (`{enabled, realtime, signatures_age_days}`), `firewall` (`{domain, private, public}`),
  `updates_pending` (do Windows Update, no que ele já sabe, sem ir à rede; uma busca à parte
  com 30 s de prazo, que fica de fora se passa dele), `last_update` (o hotfix mais novo),
  `bitlocker` (o disco do sistema, quando se lê: pede administrador) e `domain` (`{name,
  joined}`).
- `discovery.network = 192.168.0.0/24`, `.every`: os dispositivos da rede declarada (cache de
  vizinhos, mDNS/DNS-SD, SSDP), classificados pelo que anunciam, e o estado das impressoras
  por IPP (`Get-Printer-Attributes`, só leitura). Só redes privadas; só a rede em que a
  máquina está. Linux, macOS e Windows. No Windows, as interfaces, a rota padrão e os vizinhos
  vêm do PowerShell (`Get-NetIPAddress`, `Get-NetRoute`, `Get-NetNeighbor`, 5 s de prazo) e,
  quando ele não diz os vizinhos, de `arp -a` (qualquer língua do Windows).
  A cada ciclo, depois de vizinhos, mDNS e SSDP, cada dispositivo achado (e o gateway da rota
  padrão) recebe um único GET SNMP v2c de `sysDescr.0` e `sysName.0` na porta 161, com 1 s de
  espera, sem repetir, 16 no ar e no máximo 5 s no todo. Quem responde ganha
  `details.snmp = {"community", "sysdescr", "sysname"}` (textos até 200 caracteres), o nome
  pelo sysName quando não anunciava outro e o modelo pela primeira linha do sysDescr quando
  não tinha; quem não responde não ganha nada. `discovery.snmp = no` desliga a pergunta;
  `discovery.snmp_community` troca a comunidade (`public` por omissão). Ambas se dizem de longe,
  como as outras `discovery.*`.
  Depois do SNMP, cada dispositivo recebe uma tentativa de conexão TCP em cada porta conhecida
  (22 `ssh`, 80 `http`, 443 `https`, 445 `smb`, 3389 `rdp`, 631 `ipp`, 9100 `jetdirect`): 500 ms
  de espera, nada se manda e a conexão se fecha logo, 32 no ar e no máximo 5 s no todo. Cada
  porta aberta põe em `details` a chave do seu nome com `{"port": N}` e o nome em `evidence`.
  Com isso a categoria se refina, com cuidado: um `unknown` que fala `rdp` ou `smb`, ou só
  `ssh`, vira `computer_or_server`; quem fala `jetdirect` vira `printer` (menos o gateway);
  nada mais muda. `discovery.status` conta `port_probes` (conexões tentadas) e `port_answers`
  (portas abertas). `discovery.ports = no` desliga as conexões; diz-se de longe também.
  Por fim, cada dispositivo de categoria `printer` que respondeu ao SNMP (ou fala `jetdirect`)
  é lido pelo Printer-MIB (RFC 3805) e pelo Host-Resources-MIB, com a comunidade da descoberta:
  até 16 por ciclo, 10 s cada e 60 s no todo; quem não responde não ganha nada.
  `discovery.status` conta `printer_polls`; `discovery.printers = no` desliga essa leitura.
- `printer_poll.1.target`, `.community` (`public` por omissão), `.every` (300 s por omissão):
  uma impressora dita uma a uma, lida do mesmo jeito; diz-se de longe como `snmp_poll.*`.
  Quando ela não responde a nada, o fato sai com `status = unreachable`.
  O fato é `printer.status`, com `resource_id = printer:<ip>`, `device`, `ip`, `method = snmp`,
  `connection = network`, `host` vazio, `model` (hrDeviceDescr), `serial`
  (prtGeneralSerialNumber), `status` (hrPrinterStatus: `other`, `unknown`, `idle`, `printing`,
  `warmup`), `errors` (os bits de hrPrinterDetectedErrorState: `low_paper`, `no_paper`,
  `low_toner`, `no_toner`, `door_open`, `jammed`, `offline`, `service_requested`,
  `input_tray_missing`, `output_tray_missing`, `marker_supply_missing`, `output_near_full`,
  `output_full`, `input_tray_empty`, `overdue_prevent_maint`; numa impressora de tinta,
  `low_ink` e `no_ink` no lugar de `low_toner` e `no_toner`, veja abaixo), `supplies` (`{name,
  type, kind, color, level_percent, state}`: `type` entre `toner`, `ink`, `drum`,
  `waste_toner`, `fuser` e `other`; `kind` `ink` ou `toner`, veja abaixo;
  `color` pela tabela de corantes ou pelo nome; `state` `ok`, `low` até 15%, `empty` ou
  `unknown`; sem `level_percent` quando a impressora só diz "resta algum" ou não sabe: nunca
  um número negativo),
  `trays` (`{name, level_percent, state, media}`), `pages_total` (prtMarkerLifeCount), `alerts`
  (`{severity, text, code}`, só os críticos e os avisos de prtAlertTable), `uptime_seconds` e
  `console_text` (as linhas do painel, juntas por ` | `). Tudo o que der: sem Printer-MIB, o
  estado e os erros ainda vêm pelo Host-Resources.
- `host_printers = yes` (por omissão): as filas do CUPS da própria máquina (USB ou de rede),
  perguntadas ao cupsd local por IPP (CUPS-Get-Printers e Get-Printer-Attributes), no mesmo
  ritmo e para a mesma fonte de `host_metrics` (ou a cada minuto com só `host_inventory`).
  Um `printer.status` por impressora, não por fila: as filas que dividem uma identidade (o
  `uuid=` do device-uri, o `printer-uuid`, ou o modelo sem o driver mais o `serial=`) são a
  mesma impressora (a mesma HP por dois ippusb:// e um dnssd://). `resource_id =
  printer:<máquina>:<uuid>` (o do device-uri, senão o menor printer-uuid, senão o serial,
  senão a fila), `device` (a fila sem `_2`/`_3`, a de nome mais curto), `queues` (todas),
  `host`, `method = ipp`, `connection` (`usb` se alguma fila é, ou `network` ou `other`, pelo
  device-uri; `usb+network` na que não responde por nenhum dos dois, abaixo), `reachable`
  (abaixo), `model`, `kind = receipt` na impressora de cupom (veja abaixo), e da fila que
  mais diz: `status` e `printer_state` (o mesmo valor, de printer-state, como o
  `printer_state` das impressoras de rede achadas pela descoberta: `idle`, `printing`,
  `stopped` ou `unknown`; e `off`, abaixo), `errors` (os mesmos nomes, tirados de
  printer-state-reasons; `low_ink`/`no_ink` numa de tinta; e `off`), `reasons`, `supplies` (de marker-names, -colors, -levels
  e -types, nos mesmos campos do SNMP, com `kind`; -types vale nas duas grafias, a do IPP,
  `ink-cartridge`, e a do Printer-MIB que o cupsd repassa, `inkCartridge`; níveis negativos
  ficam `unknown`, sem `level_percent`) e `accepting_jobs`; `jobs` é a soma. Os motivos que o
  CUPS põe pelo backend de um trabalho (sem papel, `media-needed`/`media-empty`, atolada,
  tampa ou porta aberta, bandeja de saída cheia, bandeja de entrada faltando, e qualquer outro
  que não seja de suprimento nem da fila) só valem enquanto a fila tem trabalho: o CUPS só os
  tira quando um trabalho seguinte dá certo, e a impressora parada à espera, com papel e a fila
  vazia, seguiria "Sem papel" para sempre. Com a fila vazia (`jobs = 0`) e `printer-state`
  parada à espera, eles saem de `errors` e vão em `stale_reasons` (só para quem lê: nenhum
  alerta sai dali; o motor não deve tratá-los como erro). Com trabalho na fila (parada ou não)
  ou imprimindo, valem como sempre. Os de suprimento (`marker-supply-*`, `toner-*`,
  `media-low`) dizem o nível, não o trabalho: ficam (`low_ink`/`no_ink`, `low_toner`...), e o
  `offline-report` segue com a presença, abaixo. `stale_reasons` só vai quando há algum;
  `reasons` segue com todos. As impressoras de rede lidas pela descoberta (IPP, SNMP) dizem o
  que a própria impressora diz agora, e não mudam. O CUPS deixa a
  fila de uma impressora USB desligada parada à espera, como se nada fosse: numa fila USB
  (usb:// ou ippusb://), o coletor olha o barramento, o mesmo inventário do `host.usb`, e na
  dúvida fica com o que o CUPS diz. Com `serial=` no device-uri: ligada se um dispositivo tem
  esse serial; desligada só se não há no barramento impressora do fabricante sem serial (que
  poderia ser ela). Pelo uuid (o `uuid=` ou o printer-uuid, contra o serial do dispositivo ou
  o `UUID:` do IEEE 1284 Device ID): ligada. Senão, pelo fabricante (o do `usb://FABRICANTE/`,
  senão o do modelo; `Generic`, `Raw` e `Local` não dizem fabricante e ficam como o CUPS diz),
  contado só entre as impressoras do barramento (um teclado ou uma dock do mesmo fabricante
  não contam): nenhuma, desligada; uma só, e uma só impressora USB dele no CUPS, ligada; mais
  que isso, não se sabe. Ligada, parada à espera ou imprimindo, o `offline-report` que o CUPS
  deixa na fila não vira `offline`. Sem inventário, ou na dúvida, como antes.
  Fora do barramento, a impressora só com filas USB não responde. Com uma fila de rede
  também (a mesma impressora por ippusb:// e por dnssd://, como o macOS deixa a que um dia foi
  ligada no cabo e achada pelo Bonjour), a fila não basta: a dnssd:// é só um nome guardado, e
  o CUPS a deixa `idle` com a impressora desligada. O coletor pergunta à rede: numa dnssd://,
  o nome Bonjour é perguntado agora ao grupo mDNS (uma pergunta de uma vez só, sem o cache do
  sistema; se a impressora voltou com outro nome, sem o `(2)` de um conflito antigo, vale a
  que anuncia o mesmo `UUID` no TXT) e uma conexão TCP confirma que alguém atende no endereço
  que ela deu; numa ipp://, ipps://, socket://, lpd://, http(s)://, só a conexão TCP ao
  endereço e à porta. As perguntas de todas as impressoras vão juntas, com 2 s de prazo para
  todas (a que não respondeu nele não responde), e o que se soube vale por um minuto; a
  coleta nunca espera mais que isso. Responde: a ligação é `network`, `reachable = true`, e o
  estado, os erros e os suprimentos são os da fila de rede. Não responde (por nenhum caminho;
  daqui não se distingue desligada de fora da rede ou sem cabo): `status = off`,
  `printer_state = off`, os erros `offline` e `off` além dos que houver (o `offline` faz as
  regras de sempre dispararem), `connection` o último caminho conhecido (`usb`, ou
  `usb+network`), e `reachable = false` quando havia fila de rede. Os suprimentos são os
  últimos que o CUPS soube. `reachable` só vai quando se perguntou à rede. Uma fila de rede
  que não se sabe testar (smb, beh) fica como o CUPS diz. Na tela, `off` é "Desligada" (não
  responde: desligada ou fora da rede). Antes da 0.9.5 o mesmo caso saía `printer_state =
  disconnected` com o erro `disconnected`; o `offline` nos erros segue igual. Sem CUPS, nada. No
  Windows, as impressoras do spooler (Win32_Printer, numa chamada do PowerShell com 20 s de
  prazo): USB, de rede ou compartilhadas, sem as virtuais (PDF, XPS, OneNote, fax), com
  `method = spooler`, `connection` pela porta (USB/DOT4, TCP/IP, WSD, `\\servidor\fila`),
  `model` (o driver), `status` (`idle`, `printing`, `warmup`, `other` ou `unknown`), `errors`
  (o que o driver disse ao spooler, por três caminhos: `DetectedErrorState`,
  `ExtendedDetectedErrorState` e os bits de `PrinterState` — sem papel, atolada, tampa
  aberta, fora de linha, bandeja de saída cheia `output_full`, intervenção — mais `offline`
  com `WorkOffline`), `reasons` (os bits de `PrinterState` acesos, pelo nome: `paper_out`,
  `paper_jam`, `offline`, `door_open`, `output_bin_full`, `paused`...), `supplies` vazio (o
  spooler não os diz), `jobs` (Win32_PrintJob, somados), `port`, `default`, `shared` e
  `queues`: as filas na mesma porta com o mesmo driver são uma impressora só, com o nome da
  que mais diz (entre iguais, a que não é `(Cópia 1)`). Nada abre a porta da impressora para
  perguntar: o programa do caixa a segura.
  `kind = receipt` marca a impressora de cupom (térmica), pelo driver ou pela porta (no CUPS,
  pelo modelo e pelo device-uri): `EPSON TM-`, `TM-T`, `Elgin`, `i9`, `Bematech MP-`,
  `Daruma DR`, `Sweda`, `Diebold`, `POS` como palavra (POS-80, POS58; não PostScript),
  `Thermal`/`Térmica`, ou `Generic / Text Only` numa porta USB ou COM. Nela, `low_toner` e
  `no_toner` não valem e ficam de fora.
  Tinta ou toner (SNMP e CUPS; o spooler do Windows não diz os suprimentos): cada suprimento
  leva `kind = ink` quando o tipo é tinta (prtMarkerSuppliesType ink, inkCartridge e
  inkRibbon; marker-types `ink`, `ink-cartridge`/`inkCartridge`), `kind = toner` quando é toner
  (toner e tonerCartridge; `toner`, `toner-cartridge`/`tonerCartridge`) e, com o tipo `other`,
  pelo nome (`ink` como palavra ou `tinta` é tinta; `toner` é toner; resíduo, cilindro e fusor
  não são nenhum). Sem saber, sem `kind`. Os erros `low_toner` e `no_toner` saem como `low_ink`
  e `no_ink` quando os suprimentos baixos ou vazios que dizem o `kind` são todos tinta (ou,
  sem nenhum baixo, quando todos os que dizem são tinta); toner, misto ou sem saber ficam
  `low_toner`/`no_toner`, como antes. No Windows, sem suprimentos, ficam sempre `low_toner` e
  `no_toner`.
- `host_usb = yes` (por omissão): os dispositivos USB da própria máquina (o PinPad, o leitor
  de código de barras, a balança, a impressora de cupom), no mesmo ritmo e para a mesma fonte
  de `host_metrics`. Um fato `host.usb` por ciclo, com `resource_id = host:<máquina>`,
  `device` (a máquina), `method = os`, `status` (`error` se algum dispositivo está com erro),
  `count` (os ligados), `devices` (`{id, vendor_id, product_id, vendor, product, class, serial, status, state}`:
  `id` é `VID:PID:serial`, ou `VID:PID@porta` sem serial; `class` entre `hid`, `printer`,
  `mass_storage`, `serial`, `audio`, `video`, `smart_card` e `other`, pela classe da interface
  (`printer` quando qualquer interface é de impressora, 0x07, como a multifuncional HP, que é
  composta, com o scanner ao lado), e `serial` também para os conversores USB-serial FTDI, Prolific, Silicon Labs e WCH, que é
  como a balança chega; `status` `ok`, `error` ou `disabled`, os dois últimos só no Windows;
  `state = on`), `off_count` e `off` (os que estavam e saíram do barramento: desligados ou
  desconectados, daqui não se distingue; os mesmos campos menos `status`, com `state = off` e
  `off_since`, a primeira leitura sem ele; lembrados por até 24 h, no máximo 32, os que saíram
  por último; o que volta sai de `off` e entra em `appeared`; na tela, "Desligado") e `changes` (`appeared` e `gone`, os ids, e `appeared_classes` e `gone_classes`, a classe de
  cada um na mesma ordem, contra a leitura anterior guardada em `<dir>/host-usb.json`; vazios
  na primeira vez). Os hubs ficam de fora. No Linux, pelo /sys/bus/usb/devices; no macOS,
  pelo `system_profiler SPUSBDataType -json` (que não diz a classe: `printer` quando o
  aparelho diz um IEEE 1284 Device ID com `CLS:PRINTER`, que só vem de uma interface de
  impressora; senão, ela vem do nome); no
  Windows, pelo `Get-PnpDevice -PresentOnly` e o nome que cada um diz pelo barramento, numa
  chamada do PowerShell com 20 s de prazo. Quando a leitura falha, não sai fato (para não
  dizer que tudo sumiu).
- `site = loja-12`: o lugar onde o coletor está, carimbado em cada evento que sai.

Cada fato diz `type`, `resource_id`, `observed_at`, `ttl_seconds` e `status`, e vai pela mesma
fila em disco das outras entradas. Rodado num laboratório com um TP-Link ER605, dois Mercusys
Halo, um Chromecast, um Mac e um Linux; nenhuma impressora respondeu ainda.

## Kubernetes

Rodando dentro de um cluster, o coletor o lê pela API (só leitura, com o token da conta de
serviço do pod) e envia, a cada ciclo (`kubernetes.every`, 60 s; 0 desliga), um fato por
objeto para a fonte `observacao`, com `resource_id` `k8s:<cluster>:...`:

- `k8s.node`: `name`, `ready`, `conditions` (`MemoryPressure`, `DiskPressure`, `PIDPressure`,
  `NetworkUnavailable`), `kubelet_version`, `cpu_capacity`, `memory_capacity_mb`,
  `cpu_used_millicores` e `memory_used_mb` (do metrics-server, quando há), `pods`.
- `k8s.pod`: `namespace`, `name`, `owner` (o Deployment, no lugar do ReplicaSet), `workload` e
  `workload_kind` (o nome e o tipo do dono, para somar os pods de uma carga), `node`,
  `phase`, `ready`, `restarts`, `oomkills` (os contêineres cujo último fim foi `OOMKilled`; o
  Kubernetes guarda só o último fim de cada um), `waiting_reason` (`CrashLoopBackOff`, `ImagePullBackOff`...),
  `last_terminated_reason` (`OOMKilled`, `Error`, `Completed`) e `last_terminated_at`, o uso
  (`cpu_used_millicores`, `memory_used_mb`, do metrics-server), os limites
  (`cpu_limit_millicores`, `memory_limit_mb`) e os pedidos (`cpu_request_millicores`,
  `memory_request_mb`) somados pelos contêineres, `memory_used_percent_of_limit`, `age_seconds`. Um pod que
  terminou bem há mais de uma hora não é mais dito.
- `k8s.workload`: cada Deployment, StatefulSet e DaemonSet, com `desired`, `ready`,
  `available`, `updated`, `unavailable`, `paused` e `images` (as imagens dos contêineres do
  modelo do pod, sem repetir: o vigia marca a troca de uma delas como implantação).
- `k8s.event`: os avisos (`Warning`) novos desde o ciclo anterior, com `involved`, `reason`,
  `message` (até 500 caracteres) e `count`.

```
kubernetes.every = 60
kubernetes.namespaces = loja, pagamentos      # vazio, todos
kubernetes.cluster = prd                      # o nome no resource_id; "kubernetes" por omissão
kubernetes.api = https://10.0.0.5:6443        # só de fora do cluster, com
kubernetes.token_file = /etc/vigia/k8s-token  #   o token e
kubernetes.ca_file = /etc/vigia/k8s-ca.crt    #   as autoridades da API
```

Cada pedido à API tem 10 s de prazo, e o ciclo inteiro também tem. Sem uma permissão, o
coletor diz uma vez no log qual falta e segue com o resto; sem o metrics-server, os fatos
saem sem o uso.

**Os logs dos pods.** Com `kubernetes.logs.N.*`, o coletor acompanha o log dos contêineres dos
pods de um namespace, e cada linha com uma das palavras vira um evento na fonte `kubernetes`
(`namespace`, `pod`, `owner`, `container`, `line`, `match`, e o instante da linha em `ts`):

```
kubernetes.logs.1.namespace = pagamentos
kubernetes.logs.1.selector = app=checkout     # um seletor de rótulos, como o do kubectl
kubernetes.logs.1.container = app             # sem ele, cada contêiner do pod
kubernetes.logs.1.match = error, fatal, panic
kubernetes.logs.1.exclude = healthz
```

Um fio por contêiner, até 20 ao mesmo tempo, cada um numa conexão aberta (`follow=true`). A
lista de pods é refeita a cada ciclo: os fios começam com os pods novos e param com os que se
foram. Quando a conexão cai, o fio retoma do instante da última linha lida e descarta o que
já tinha lido; esse instante fica em disco (`kubernetes-logs.marks`), e um coletor que
reinicia retoma de onde parou.

**Instalar.** [`packaging/kubernetes/vigia-coletor.yaml`](packaging/kubernetes/vigia-coletor.yaml)
traz tudo: o namespace `vigia`, a conta de serviço, o papel de só leitura e a ligação dele, o
Secret da chave do coletor, o arquivo da máquina num ConfigMap e o Deployment (uma réplica,
sem root, com a raiz só de leitura, 20m/32Mi pedidos e 200m/128Mi de teto). Troque o endereço
do vigia e a chave, e:

```sh
kubectl apply -f packaging/kubernetes/vigia-coletor.yaml
kubectl -n vigia logs deploy/vigia-coletor
```

O que cada permissão do papel é para (o `watch` não é usado hoje: o coletor lista a cada ciclo):

| Recurso | Verbos | Para |
|---|---|---|
| `nodes` | get, list, watch | `k8s.node` |
| `pods` | get, list, watch | `k8s.pod`, e achar os pods cujo log se acompanha |
| `pods/log` | get | acompanhar o log dos pods pedidos |
| `events` | get, list, watch | `k8s.event` |
| `namespaces` | get, list, watch | ainda não usada: pedida para ver os namespaces sem mudar o papel depois |
| `deployments`, `statefulsets`, `daemonsets` (apps) | get, list, watch | `k8s.workload` |
| `replicasets` (apps) | get, list, watch | o Deployment dono de cada pod |
| `nodes`, `pods` (metrics.k8s.io) | get, list | o uso de CPU e memória |

A fila fica num `emptyDir`: some com o pod. Para não perder o que está na fila quando o pod é
recriado, troque-o por um volume persistente.

## Aplicações (APM)

As chamadas que entram e saem de cada serviço, sem instrumentar a aplicação: quem mede é o
[Beyla](https://grafana.com/docs/beyla/) (Grafana, Apache 2.0, eBPF), que roda ao lado do
coletor e expõe métricas Prometheus; o coletor lê esse endpoint a cada `apm.every`, tira a
diferença entre duas leituras e manda, por janela, dois fatos para a fonte `observacao`:

- `apm.red`, um por serviço, rota e método, do lado de quem atende (HTTP e gRPC), com
  `resource_id` `apm:<cluster>:<namespace>/<serviço>`: `namespace`, `application`, `service`,
  `kind`, `route`, `method`, `calls`, `errors`, `sum_ms` e `buckets` (`[{le_ms, count}]`: as
  contagens da janela em cada faixa, não acumuladas; a última com `le_ms: null`), além de
  `observed_at`, `window_seconds` e `cluster`.
- `apm.edge`, um por ligação, com `resource_id` `apm-edge:<cluster>:<de>-><para>`: `from`
  (`service`, `namespace`, `application`), `to` (`service`, `namespace` e `application` quando
  se sabem, `kind`: `service`, `database`, `queue` ou `external`) e as mesmas somas. As
  ligações vêm das chamadas de cliente (HTTP, gRPC, `db_client_*`, `messaging_*`), do lado de
  quem chama: o destino que o Beyla põe em `server_address` (o nome do Service como o processo
  o chamou, `frete`, `frete.loja` ou `frete.loja.svc.cluster.local`; o ClusterIP; o IP do pod;
  o nome da carga; o nome de serviço do pod de destino, o rótulo `app.kubernetes.io/name`, que
  num Helm chart é o mesmo em todas as cargas) é resolvido pela API do cluster até a carga que
  atende: o Service pelo seletor e pelas EndpointSlices (que pod atende que porta, também a que o
  contêiner não declara); com mais de uma carga possível, a única que atende na porta chamada,
  senão, num banco ou fila sem porta, a que atende o sistema (`redis`: imagem de redis ou porta
  6379; `postgresql`, `mysql`, `mongodb`, `kafka`, ...). Quando nada escolhe, a ligação vai para
  o nome do Service, nunca some. `localhost` é o próprio pod: um banco ou fila ali vira o sistema
  dele (`redis`), e HTTP para si mesmo não é ligação. O que não
  se resolve e é de fora do cluster sai `external`; banco e fila, pelo nome que vieram. O grafo
  de serviços do Beyla 2.x (`traces_service_graph_*`, do lado de quem atende) entra só onde as
  chamadas de cliente não deram a ligação: a mesma chamada não é contada duas vezes.

O serviço é a carga do Kubernetes (o Deployment, o StatefulSet, o DaemonSet ou o dono do pod),
senão o `service_name` do Beyla (que no Beyla 3 é muitas vezes o mesmo para todos os pods de
uma aplicação). A aplicação é o rótulo `app.kubernetes.io/part-of` do pod
(que o Beyla põe em `service_namespace`; quando não põe, o coletor o lê da carga pela API do
cluster e guarda por 10 minutos), senão o namespace. Erro é status HTTP 500 ou mais, gRPC com
erro do servidor (UNKNOWN, DEADLINE_EXCEEDED, UNIMPLEMENTED, INTERNAL, UNAVAILABLE, DATA_LOSS),
falha no grafo do Beyla, falha de conexão do lado de quem chama, ou `error_type` numa chamada a
banco ou fila.

A primeira leitura só serve de base. Um contador que volta para trás (o Beyla reiniciou) conta
do zero; uma série nova conta inteira; uma que some é esquecida. Série sem chamada na janela
não vira fato.

```
apm.enabled = yes
apm.metrics_url = http://127.0.0.1:9400/metrics   # o padrão; só desta máquina
apm.every = 60                                    # de 15 a 600 s
apm.namespaces = loja, pag*                        # vazio, todos menos os de sistema
apm.exclude_namespaces = *-test
apm.cluster = prd                                  # por omissão o site, senão o nome do coletor
apm.application = erp                              # só fora do Kubernetes; por omissão o nome da máquina
apm.include_containers = no                        # só fora do Kubernetes; yes inclui os processos em contêineres; docker, só os do Docker
apm.docker_socket = /var/run/docker.sock           # com docker: onde perguntar o nome dos contêineres
```

Os namespaces de sistema (`kube-system`, `kube-public`, `kube-node-lease` e `*-system`) ficam
de fora, a não ser que sejam pedidos pelo nome em `apm.namespaces`. O endereço das métricas é
desta máquina (`127.0.0.1`, `::1` ou `localhost`); outro só com `apm.allow_remote = yes` no
arquivo da própria máquina, que de longe não se diz. Só no Linux, onde o Beyla roda; no
Windows a configuração diz que não há.

**O que é coletado, e o que não é.** Só metadados das chamadas: o serviço, a rota, o método, o
status, o destino (o nome do host, do banco ou da fila), o tempo e a contagem. Nunca o corpo,
os cabeçalhos, os parâmetros da URL ou os valores de SQL: o Beyla não os põe nas métricas, e
a rota é generalizada de novo no coletor antes de sair da máquina: cada pedaço com número,
CPF, CEP, UUID, e-mail, hexadecimal longo ou token vira `{id}` (`/clientes/123.456.789-09` →
`/clientes/{id}`), e a consulta (`?...`) nunca sai.

**O perfil sob demanda.** Com `apm.enabled`, o coletor pergunta ao vigia a cada 5 s
(`GET /collectors/<nome>/requests`, com a chave de `apm.key`) se há pedido de perfil de um
serviço. Quem amostra as pilhas é o [perfilador eBPF do OpenTelemetry](https://github.com/open-telemetry/opentelemetry-ebpf-profiler)
(Apache 2.0), que entende Python, Java, Go, Node.js, Ruby, PHP e .NET sem instrumentar e roda
ao lado do Beyla, com as mesmas capacidades. Ele não sabe ser ligado por um pedido nem se
limitar a um pod: roda o tempo todo, a 19 amostras por segundo, e manda as pilhas de todos os
processos do nó, em OTLP/HTTP com JSON, só para o coletor (`apm.profiles_listen`,
`127.0.0.1:9401` por omissão; só loopback). O fato leva `hz`, a taxa de amostragem de CPU do
perfilador, que o coletor não mede: lê de `apm.profiles_hz` (19 por omissão). Ela e o
`samples_per_second` do perfilador nos manifestos (`packaging/`, 19) têm de andar juntas: se um
muda, mude o outro. O coletor lê pela API do cluster os contêineres dos
pods do serviço, junta as pilhas deles pelos segundos pedidos (de 5 a 300) numa árvore e manda
o fato `apm.profile`: `request_id`, `cluster`, `namespace`, `service`, `at`, `seconds`,
`samples`, `hz`, `state` e `flame` (`{name, value, children}`, no máximo 2 000 quadros; os de menos
amostras viram "outros"; uma pilha com mais de 100 quadros fica com os 99 mais perto da folha,
abaixo de um quadro "[mais fundo]"). As pilhas casam com o serviço pelo `container.id` que o
perfilador põe no recurso (o 0.166 o põe pelo índice no dicionário, `keyStrindex` e
`stringValueStrindex`). Só nomes de função (ou, sem símbolo, o nome do arquivo); nunca
argumentos ou variáveis. `state` é `done`; `unsupported` quando o perfilador não mandou nada
durante o perfil (o kernel sem eBPF, sem as capacidades, o contêiner dele parado);
`elsewhere` ("não roda neste nó") quando o serviço não tem contêiner no nó deste coletor, e o
vigia oferece o pedido a outro coletor do cluster; `failed` quando o pedido é de outro
cluster, malformado, ou os pods não puderam ser lidos. Um serviço que não usou CPU sai `done` com zero amostras e o motivo.
`apm.profiles = no` desliga.

**Onde ele espera.** Com a extensão `offcpu` do perfilador (a variante
`packaging/kubernetes/apm/offcpu`; numa máquina, as linhas comentadas de `vigia-perfilador.yaml`:
`extensions.offcpu.threshold` e `probes: [offcpu]` no receptor `profiling`), ele manda também, num perfil à parte com o tipo de amostra `off_cpu` em
nanossegundos, a pilha de uma thread quando ela volta à CPU e quanto tempo ficou fora dela
(rede, disco, lock, sono). O coletor junta essas pilhas do serviço numa segunda árvore,
`offcpu` (`{name, value, children}`, o valor em milissegundos de espera, não amostras), ao lado
de `flame`, e diz `offcpu_state`: `done`, ou `unsupported` com `offcpu_reason` quando nenhuma
espera chegou do perfilador na janela (a extensão desligada, ou o kernel sem o
`finish_task_switch`). `threshold: 0.005` guarda uma em cada 200 saídas da CPU: o eBPF roda em
toda troca de contexto, mas só desenrola a pilha dessa parte, então a árvore é uma amostra da
espera, proporcional a ela. No lab (24 CPUs, ~125 mil trocas de contexto por segundo) o
perfilador foi de ~8 para ~17 milicores com ela (média de 10 min, `kubectl top`), a memória igual
(~340 Mi); por passar do dobro, ela vem desligada, e os perfis saem com `offcpu_state: unsupported`.

**Instalar no Kubernetes.** [`packaging/kubernetes/apm/base/vigia-coletor-apm.yaml`](packaging/kubernetes/apm/base/vigia-coletor-apm.yaml)
(`kubectl apply -k packaging/kubernetes/apm/base`)
põe um pod por nó (DaemonSet) com três contêineres: o coletor, só com `apm.*`; o Beyla
(`grafana/beyla:3.46.0`; o 2.8.5 não carrega num kernel 7.0), com a descoberta pelos mesmos
namespaces, as rotas pela heurística, as métricas `application` (`metrics.features`, no 3.x) na
porta 9400, o nome do cluster em `OTEL_EBPF_KUBE_CLUSTER_NAME` e a resolução de nomes só pelo
DNS (`name_resolver.sources: [rdns]`: com a fonte `k8s`, o Beyla troca o IP de destino pelo
`service_name`, que não diz a carga); e o perfilador
(`otel/opentelemetry-collector-ebpf-profiler:0.166.0`). Vai ao lado de `vigia-coletor.yaml`,
não no lugar dele.

O que o pod gasta, medido no lab (um nó, umas 40 cargas instrumentadas em dois namespaces,
`kubectl top` a cada minuto por 10 minutos; a memória é a em uso, sem o cache que o kernel
devolve):

| Contêiner | Memória | CPU | Pedido / limite no manifesto |
|---|---|---|---|
| coletor | ~21 Mi (33 Mi antes dos cortes) | 0,003 | 32 Mi / 128 Mi; 20m / 200m |
| beyla | ~510 a 540 Mi (145 Mi do processo, ~410 Mi de mapas eBPF) | 0,19 a 0,26; 0,5 ao subir | 600 Mi / 1 Gi; 200m / 1 |
| profiler | ~320 Mi (o cgroup chega a ~700 Mi com os mapas e o cache dos executáveis) | 0,013 com o nó calmo, ~0,34 com ele ocupado (carga 16) | 320 Mi / 768 Mi; 50m / 500m |

A variante sem o perfilador (`packaging/kubernetes/apm/no-profiler`) é o pod sem a última
linha: ~530 Mi e ~0,2 CPU. O Beyla não encolhe mais sem perder o que mede: o grosso são os
mapas eBPF dele, que não têm opção de tamanho documentada. Desligado no manifesto, por nada
disso ser lido: os histogramas de tamanho de corpo (`application_red` no lugar de
`application`), as métricas de DNS (`instrumentations` sem `dns`) e os metadados de pods de
outros nós (`meta_restrict_local_node`: o destino lá fica como IP, que o coletor resolve); o
texto lido a cada minuto caiu de ~6,0 para ~4,6 MB, com os mesmos serviços, ligações e baldes
de tempo (p50/p95/p99 iguais). O perfilador segue com todos os interpretadores, a 19 Hz, sem
off-CPU. O limite dele é de 768 Mi e não menos: o cgroup conta também os mapas eBPF (~240 Mi)
e o cache dos executáveis que ele lê, e com 512 Mi ele vivia no teto e o kernel recusava nós
novos do mapa dos processos ("Failed to update pid_page_to_mapping_info ... cannot allocate
memory", trechos sem símbolo).

| Contêiner | Permissões | Para |
|---|---|---|
| coletor | nenhuma capacidade, usuário 65532, raiz só de leitura | ler `127.0.0.1:9400` e mandar ao vigia |
| beyla | root sem `privileged`; só `BPF`, `PERFMON`, `SYS_PTRACE`, `NET_RAW`, `DAC_READ_SEARCH`, `CHECKPOINT_RESTORE`; `hostPID` no pod; `/sys/fs/cgroup` do nó, só leitura | carregar os programas eBPF, ver os processos do nó e ler os executáveis deles |
| profiler | as mesmas do beyla, mais `SYSLOG` (os endereços de `/proc/kallsyms`) e `SYS_RESOURCE` (o limite de memória travada dos mapas eBPF); `/sys/kernel/tracing` do nó, só leitura | amostrar as pilhas dos processos do nó |

Nenhum dos dois ganha `SYS_ADMIN`. Testado num Ubuntu com kernel 7.0 e
`kernel.perf_event_paranoid = 4`: o Beyla mede e o perfilador amostra. Sem `SYS_ADMIN` o Beyla
só não propaga o contexto entre chamadas Go nem lê os sockets já abertos de outro namespace de
rede ("join target netns: operation not permitted" no log), o que não muda as métricas. Se o
perfilador não subir, o log do contêiner `profiler` diz, e os perfis saem `unsupported`; as
métricas seguem.

O papel (`ClusterRole`) é de só leitura: `pods`, `services` e `nodes`, e os `replicasets`,
para o Beyla pôr o namespace, a carga e o nó nas métricas; `deployments`, `statefulsets` e
`daemonsets`, para o coletor ler o `app.kubernetes.io/part-of` que faltar; `pods` e `services`,
também para o coletor resolver o destino das chamadas (relidos a cada 2 minutos) e achar os
contêineres do serviço de um perfil; `endpointslices`, para o coletor saber que pod atende que
porta (sem a permissão, um papel antigo, ele avisa uma vez e resolve só pelo seletor). O Beyla não sabe
escutar só no loopback: a porta 9400 abre no pod, e uma `NetworkPolicy` fecha a entrada nele.

**Níveis de permissão.** O Beyla e o perfilador pedem o mínimo que o kernel deixa; o que passar
disso é uma condição do nó, dita aqui e numa variante à parte do manifesto
([`packaging/kubernetes/apm/`](packaging/kubernetes/apm), `kubectl apply -k <pasta>`). O
contêiner do coletor nunca ganha nada disso: em todos os níveis ele roda sem capacidade nenhuma,
usuário 65532, raiz só de leitura.

| Nível | Pasta | Quando | O que dá ao Beyla e ao perfilador | Como saber que precisa |
|---|---|---|---|---|
| 0 (padrão) | `base` | kernel 5.8 ou mais novo, sem SELinux que barre: Ubuntu, Amazon Linux 2023, AL2 com kernel 5.10, o lab (kernel 7.0, `perf_event_paranoid = 4`) | sem `privileged`; só `BPF`, `PERFMON`, `SYS_PTRACE`, `NET_RAW`, `DAC_READ_SEARCH`, `CHECKPOINT_RESTORE` (o perfilador, mais `SYSLOG` e `SYS_RESOURCE`); `hostPID` no pod; tracefs e cgroup do nó só para ler | — |
| 1 | `bottlerocket` | SELinux em modo enforcing que prende os contêineres no `container_t`: Bottlerocket, EKS Auto Mode | o nível 0 e o rótulo SELinux `super_t` (o de contêiner "com superpoderes" do Bottlerocket; `spc_t` num RHEL); sem `privileged` | o perfilador não sobe ("failed to load eBPF tracer: ... operation not permitted") ou o Beyla não instrumenta nada, com as capacidades certas; `avc: denied ... container_t` na auditoria do nó |
| 2 | `sys-admin` | kernel anterior ao 5.8 (sem `CAP_BPF`/`CAP_PERFMON`), ou um que não honra o `CAP_PERFMON` com `perf_event_paranoid` acima de 2 | o nível 0 e `SYS_ADMIN` | Beyla: `Required system capabilities not present, Beyla may malfunction` com `the following capabilities are required: CAP_PERFMON, CAP_BPF`; perfilador: `failed to start "profiling" receiver: failed to load eBPF tracer: ... map create: operation not permitted` |
| 3 | `privileged` | último recurso: um kernel ou runtime que recusa eBPF a quem não é privilegiado mesmo com `SYS_ADMIN` | `privileged: true` (todas as capacidades, sem seccomp nem SELinux/AppArmor) | o nível 2 aplicado e as mesmas linhas no log |

As linhas do nível 2 são do lab, com as capacidades tiradas de propósito; a do nível 1 segue o
que o Bottlerocket documenta e o que a Datadog usa nele, sem ter sido medida aqui. O estado que
o coletor diz ao vigia mostra a falta sem abrir o log (abaixo). `no-profiler` é a variante sem
o perfilador (sem os perfis sob demanda; as métricas e as ligações iguais).

**O estado do APM no vigia.** O coletor diz ao vigia como estão o Beyla e o perfilador no campo
`error` do estado que `GET /collectors` mostra (o mesmo `POST /collectors/<nome>/sync` dos
coletores geridos; um coletor de APM avulso o manda a cada minuto com a chave de `apm.key`, sem
aplicar o que o vigia responder, e precisa estar cadastrado lá com ela): "APM: Beyla sem
resposta em http://127.0.0.1:9400/metrics (...)", ou "APM: perfilador nunca enviou pilhas" / "sem
enviar pilhas há N min" (5 minutos sem nada, e ele manda a cada 5 s), cada um com o contêiner
cujo log olhar e o nível que talvez falte. Vazio quando os dois servem.

**O diagnóstico do nó (`node.preflight`).** Com `apm.enabled`, o coletor olha o nó ao subir, a
cada minuto, e manda o fato à fonte de `apm.key` ao subir, a cada hora e quando o que ele diz
muda: `{type: "node.preflight", resource_id: "preflight:<cluster>/<nó>", cluster (só no
Kubernetes), node, os, os_image, kernel, arch, btf, selinux ("enforcing" | "permissive" | "off"),
perf_event_paranoid, kptr_restrict, cap_bpf (kernel 5.8 ou mais novo), tracefs, level_needed
(0 a 2), reasons: [...]}`, com `ttl_seconds` de 2 horas. No pod, os arquivos do kernel são os do
nó (`/proc/sys/kernel/*`, `/sys/kernel/btf/vmlinux`, `/sys/fs/selinux/enforce`; o tracefs vem
montado só para ler e só se olha o tipo dele); o nome do nó vem de `NODE_NAME` (a API
descendente, no manifesto) e o sistema (`osImage`) e a arquitetura, de `GET /api/v1/nodes/<nó>`.
Sem `/sys/fs/selinux` no contêiner, um rótulo SELinux no processo (`.../container_t`) diz que o
SELinux está ligado, e ele é tomado como enforcing. Numa máquina, tudo vem dela mesma. O nível:
1 para Bottlerocket ou SELinux em enforcing; 2 para kernel anterior ao 5.8, ou quando o Beyla
nunca respondeu desde que o coletor subiu (ou o perfilador não mandou pilhas em 5 minutos) e o
que ele diz é falta de permissão ("operation not permitted", "permission denied", EPERM,
"capabilities"). No Kubernetes, isso vem do contêiner `beyla` ou `profiler` no pod (`POD_NAME`,
`POD_NAMESPACE`; o fim do log entra na mensagem pelo `FallbackToLogsOnError`); numa máquina, do
journal das unidades `vigia-beyla` e `vigia-perfilador` (`journalctl -u`, que o usuário do
coletor lê com o grupo `systemd-journal` ou `adm`). Só o silêncio não sobe o nível: ao subir
pela primeira vez o Beyla pode levar minutos instrumentando os processos, e o log diz
"apm: aguardando o Beyla: ..." com o nível em 0; outra coisa (morto por memória, imagem que não
baixa) também não sobe. O nível 3 não sai daqui. O log do
coletor diz a mesma coisa numa linha ("apm: this node needs level 2: ...").

**Numa máquina Linux, sem Kubernetes.** O mesmo coletor, com o Beyla e o perfilador como
serviços do systemd ao lado ([`packaging/linux/`](packaging/linux): `vigia-beyla.service`,
`vigia-perfilador.service`, as configurações deles e `nivel-2.conf`, que o instalador do vigia
copia), lê o Beyla em `127.0.0.1:9400` e recebe o perfilador em `127.0.0.1:9401` como no
cluster. Sem API de cluster (sem conta de serviço nem `kubernetes.*`), o serviço é o
`service_name` do Beyla (o executável, ou o `OTEL_SERVICE_NAME` do processo), o namespace fica
vazio, a aplicação é o nome da máquina (ou `apm.application`), e `apm.namespaces` não se aplica.
Os processos em contêineres (Docker, containerd, pods do k3s) ficam de fora por omissão, para o
mesmo pod não contar duas vezes numa máquina que também roda o APM do Kubernetes: o Beyla os
exclui (`containers_only` em `exclude_instrument`) e, por garantia, o coletor descarta toda
série com rótulo `k8s_*` ou `container_*`. `apm.include_containers = yes` os inclui (e se tira
a entrada `containers_only` do `vigia-beyla.yaml`).

**Aplicações em Docker.** `apm.include_containers = docker` inclui os contêineres do Docker (ou de outro runtime fora do
Kubernetes) e deixa os pods de fora. É uma chave como as outras: vem na versão da configuração
que a tela do vigia escreve ("Incluir aplicações em Docker"), e o coletor a aplica na hora, sem
reinstalar, quando a máquina já foi instalada com Docker (veja abaixo). O coletor separa um
contêiner de um pod de dois jeitos, conforme a série que o Beyla dá:

- **com o pid** (`instance="<máquina>:<pid>"`, como num processo da máquina): pelo cgroup do
  processo (`/proc/<pid>/cgroup`): debaixo de `kubepods`, um pod, que fica de fora; num escopo de
  contêiner (`docker-<id>.scope`, `/docker/<id>`, `libpod-<id>.scope`, `nerdctl-<id>.scope`), um
  contêiner, pelo id;
- **sem o pid**: com os contêineres à vista, o Beyla 3 põe nas séries de um contêiner
  `instance="<serviço>.<contêiner>"` e `container_name="projeto-servico-1"`, sem o pid. O coletor
  acha o contêiner pelo nome na lista do Docker; um nome que o Docker não lista (o contêiner de
  um pod, de outro runtime) fica de fora. Sem acesso ao Docker, fica o nome que o Beyla deu.

O **serviço** de um contêiner é o do Compose (`com.docker.compose.service`) e a **aplicação** é
o projeto do Compose (`com.docker.compose.project`); sem Compose, o serviço é o nome do
contêiner e a aplicação a da máquina. O mesmo serviço em dois projetos da máquina vira
`<projeto>-<serviço>` nos dois. O coletor pergunta ao Docker pelo socket (`apm.docker_socket`,
`GET /containers/json`, a cada minuto, e de novo em 10 s quando aparece um nome que não estava
na lista); sem acesso a ele, `container-<id curto>`. As ligações também saem pelo nome: uma
chamada a uma porta da máquina que um contêiner publica (`localhost:8100`, pelo `docker-proxy`)
vai para o contêiner, e uma chamada de um contêiner a outro do mesmo projeto pelo nome do
serviço (`db:5432`, `api:8000`) vai para ele, com o projeto como aplicação.

Para isso o `vigia-beyla.yaml` vê os contêineres (sem a entrada `containers_only`) e deixa de
fora o `docker-proxy` (quem atende é o contêiner), e o coletor precisa do grupo `docker` e da
família `AF_UNIX` na unidade (`/etc/systemd/system/vigia-coletor.service.d/docker.conf`); o
instalador do vigia faz as três coisas com `include_containers: "docker"`. O grupo `docker` vale
tanto quanto root na máquina: é escolha de quem instala.

**O que a tela mostra.** A cada 10 minutos, e quando muda, o coletor manda o fato `apm.docker`:
`mode` (`no`, `yes` ou `docker`), `present` (há Docker na máquina), `docker` (`ok`, `absent`,
`denied` ou `error`), `beyla_sees_containers` (lido do `/etc/vigia-beyla.yaml`; `null` quando
não se lê), `containers` (quantos o Docker lista), `ok` e `status`, uma frase para a tela:
`ok`, "sem acesso ao Docker: reinstale com Docker" (pedido `docker`, sem o grupo), "o Beyla não
vê os contêineres: reinstale com Docker" (pedido, com o `containers_only` ainda no Beyla) ou
"sem Docker nesta máquina". Com `mode = no` e `present = true`, a tela pode oferecer a chave.

**O custo do Beyla com os contêineres à vista.** O `vigia-beyla.yaml` relê os processos a cada
30 s (`discovery.poll_interval`, 5 s por omissão do Beyla), só olha um processo que já vive há
10 s (`min_process_age`), não propaga o contexto de rastreamento nem guarda cabeçalhos
(`ebpf.context_propagation: disabled`, `track_request_headers: false`: o coletor só lê
métricas) e deixa de fora o que roda em volta das aplicações sem atender nada (shells, `pause`,
`tini`, `dumb-init`, `sleep`, `tail`, `busybox`, `buildkitd`, `qemu-*`, `ngrok`,
`gitlab-runner-helper`, outros Beyla e `otelcol`). Os runtimes das aplicações (java, php,
apache2, nginx, os bancos) não saem: num nó que também roda um cluster, os pods ficam de fora
pelo cgroup ou pelo nome, no coletor. Medido numa máquina com cerca de 30 contêineres: o Beyla
foi de 33-36% para ~16% de CPU e de 378 para ~300 MB. Um processo novo é visto em até 30 s. O
mapa de serviços não perde ligação: elas vêm das chamadas de cliente (`http_client_*`,
`db_client_*`, com o destino), não da propagação do contexto. O que ainda pesa no Beyla é o
número de processos da máquina, que ele relê a cada volta: um contêiner que deixa milhares de
processos zumbis (sem `init`, filhos que ninguém espera) torna cada volta cara, e o Beyla 3.46
não tem opção para pular os processos `defunct`; o remédio é no contêiner (`init: true` no
Compose, ou `--init`).

**Os processos da máquina.** Fora do Kubernetes, a cada leitura do Beyla o coletor manda o
fato `apm.processes`: os 20 processos que mais usaram a CPU desde a leitura anterior (de
`/proc/<pid>/stat` e `statm`), com o pid, o nome, a CPU em % de um núcleo, a memória, e o
serviço que o Beyla deu a ele, quando deu. É a lista que o vigia oferece para perfilar um
processo qualquer da máquina, também um que não atende nada que o Beyla veja (um túnel, um
agente): o pedido diz o `pid` (ou o `process`, o nome do executável) e as pilhas que valem são
as desse processo. Cada processo da lista vai com o `start` (o campo 22 de `/proc/<pid>/stat`), e o
pedido também: antes de abrir o perfil o coletor confere que o pid ainda é aquele processo, e
recusa um que acabou ou cujo pid é agora de outro. O pedido diz o `collector` a quem se dirige;
outro coletor do mesmo cluster o recusa. No Kubernetes um pedido assim volta `failed`: lá o
perfil é por serviço.

**As NodePorts do cluster.** No Kubernetes, a cada 2 minutos, com a lista de pods e Services, o
coletor de aplicações lê os nós (`/api/v1/nodes`, que o papel já permite) e manda o fato
`apm.nodeports`: os nós com os endereços deles e cada NodePort com o Service e a carga que a
atende (quando uma só atende), até 50 nós (8 endereços cada) e 200 portas. O vigia liga assim a chamada de uma máquina a `<nó>:<porta>`
(um túnel na máquina do cluster, por exemplo) ao serviço do cluster que a atende.
O destino de uma chamada fica pelo endereço, `host:porta` (o loopback com o nome da máquina:
`localhost:6379` vira `<máquina>:6379`); o de fora segue `external`. Um pedido de perfil diz só o
serviço, e as pilhas que valem são as dos processos com esse executável, esse `service.name`, ou
na unidade do systemd com esse nome (de `/proc/<pid>/cgroup`); `elsewhere` nunca se aplica. Os
serviços do Beyla e do perfilador rodam como root só com as capacidades do nível (o coletor não
ganha nenhuma) e só falam pelo loopback (`IPAddressAllow=localhost`).

**No EKS.**

- Nós: Amazon Linux 2023, Amazon Linux 2 (kernel 5.10) e Ubuntu, no nível 0; Bottlerocket,
  no nível 1; EKS Auto Mode roda Bottlerocket com SELinux e raiz só de leitura, então nível 1, e
  a AWS não diz se aceita `hostPID` e as capacidades num DaemonSet do cliente: teste num pool
  antes. Graviton (arm64): a imagem do coletor tem as duas arquiteturas, a do Beyla e a do
  perfilador também. Fargate não: não roda DaemonSet, nem pod privilegiado ou com rede/PID do
  host, e cada pod tem o kernel dele. Nós Windows também não (o eBPF é do Linux). Nos dois, a
  alternativa são os agentes de linguagem do OpenTelemetry na aplicação.
- O namespace: o Pod Security Admission no nível `baseline` ou `restricted` recusa `hostPID`,
  os volumes do nó e as capacidades além das padrão; o `vigia` precisa de
  `pod-security.kubernetes.io/enforce: privileged` (o nome do perfil do PSA, não o modo dos
  contêineres, que seguem sem `privileged` nos níveis 0 a 2):
  `kubectl label namespace vigia pod-security.kubernetes.io/enforce=privileged`.
- As imagens no ECR, quando o cluster não sai para a internet:

  ```
  aws ecr create-repository --repository-name vigia-coletor
  aws ecr create-repository --repository-name beyla
  aws ecr create-repository --repository-name opentelemetry-collector-ebpf-profiler
  aws ecr get-login-password | docker login --username AWS --password-stdin <conta>.dkr.ecr.<região>.amazonaws.com
  # as duas arquiteturas de uma vez, com o índice
  docker buildx imagetools create -t <conta>.dkr.ecr.<região>.amazonaws.com/vigia-coletor:<versão> ghcr.io/andremarcelonunes/vigia-coletor:<versão>
  docker buildx imagetools create -t <conta>.dkr.ecr.<região>.amazonaws.com/beyla:3.46.0 grafana/beyla:3.46.0
  docker buildx imagetools create -t <conta>.dkr.ecr.<região>.amazonaws.com/opentelemetry-collector-ebpf-profiler:0.166.0 otel/opentelemetry-collector-ebpf-profiler:0.166.0
  ```

  e troque o `image:` dos três contêineres (num overlay, `images:` do kustomize).
- A saída: o pod fala com o vigia (`vigia =`, HTTPS) e com a API do cluster; libere esse destino
  no security group dos nós e numa `NetworkPolicy` de saída, se houver. Nada entra no pod.
- `OTEL_EBPF_KUBE_CLUSTER_NAME` no Beyla, igual a `apm.cluster`: fora das nuvens que ele
  reconhece ele não acha o nome sozinho, e no EKS ele pode demorar a perguntar aos metadados da
  instância (o IMDSv2 com limite de 1 salto não responde ao pod): diga o nome.

## Ler a ferramenta que o cliente já tem

Quando o cliente já tem um Zabbix, um PRTG, um Prometheus ou um Datadog, o coletor o lê pela
API, com uma conta que só lê: nada é instalado nem mudado na ferramenta, nem um webhook. É
nativo (sem Python nem script), e roda também no Windows de uma filial. Três ciclos:

- **Os problemas** (`pull.N.state_every`, 60 s): o conjunto dos abertos fica em
  `<dir>/pull-N.state.json`, e só o que muda sai: um problema novo vira um alerta, um que
  sumiu vira uma recuperação, um que mudou de severidade sai de novo. O corpo é o que o
  webhook da ferramenta mandaria, e vai para a fonte da biblioteca dela (`zabbix`, `prtg`,
  `alertmanager`, `datadog`), que lhe dá forma. A primeira vez, sem estado guardado, saem os
  abertos como alertas (o vigia descarta os repetidos), nunca recuperações. Uma leitura que
  falha não diz que os problemas sumiram: nada sai, e o estado fica.
- **As medidas** (`pull.N.metrics_every`, 300 s; 0 desliga): um fato `metric.sample` por host
  e medida, na fonte `observacao`, com `resource_id` `<ferramenta>:<host>` e `tool`, `host`,
  `metric`, `value`, `unit`. Só as essenciais, com o nome normalizado: `cpu_percent`,
  `memory_used_percent`, `disk_used_percent` (com `mount`), `ping_ok`, `ping_ms`, `if_up`,
  `if_in_bps` e `if_out_bps` (com `interface`); e `agent_ok` (o `agent.ping` do Zabbix) e
  `target_up` (o `up` do Prometheus).
- **O inventário** (`pull.N.inventory_every`, 3600 s; 0 desliga): o fato `tool.inventory`,
  com os hosts que a ferramenta vê (`host`, `ip`, `groups`, `tags`, os modelos, os tipos de
  sensor, os jobs ou as aplicações, e `status`), em pedaços de 200 hosts (`part`, `parts`).

Cada pedido tem 15 s de prazo, e cada ciclo também tem o seu; as listas grandes vêm em
páginas. Uma ferramenta fora do ar, ou uma permissão que falta, é dita uma vez no log por
motivo, e o coletor segue com o resto.

```
pull.1.tool            = zabbix                 # zabbix, prtg, prometheus ou datadog
pull.1.url             = https://zabbix.cliente.com/zabbix
pull.1.token_file      = /etc/vigia-coletor/zabbix-token   # ou pull.1.token
pull.1.ca_file         = /etc/vigia-coletor/cliente-ca.pem # a autoridade da casa, se há
pull.1.state_every     = 60
pull.1.metrics_every   = 300                    # 0 desliga
pull.1.inventory_every = 3600                   # 0 desliga
pull.1.source          = zabbix                 # por omissão, a fonte da ferramenta
pull.1.facts_source    = observacao
```

Tudo se diz também de longe, pela tela do vigia, menos os `*_file` (os segredos e as
autoridades ficam na máquina; ditos no arquivo dela, valem para a ferramenta de mesmo número
que vier de longe).

| Ferramenta | O que se lê | A conta |
|---|---|---|
| Zabbix (5.0 em diante) | `problem.get` e `event.get` (os problemas e o host de cada um), `host.get` (os hosts sem resposta, `available`/`active_available`/interface = 2, viram o problema "host sem resposta"; e o inventário), `item.get` com as chaves `system.cpu.util`, `vm.memory.utilization`, `vfs.fs.size[*,pused]`, `icmpping`, `icmppingsec`, `net.if.in/out`, `net.if.status`, `agent.ping`, de 100 em 100 hosts | Um usuário do tipo *User* num grupo com permissão de **leitura** nos grupos de hosts a ver, e um **token de API** dele (`pull.N.token`). O token vai no cabeçalho `Authorization: Bearer` (6.4 em diante); um Zabbix mais velho o recebe no corpo (`auth`), o que o coletor percebe sozinho. |
| PRTG | `/api/table.json?content=sensors` com `filter_status` 5, 4, 10, 13 e 14 (fora do ar, aviso, incomum, fora do ar reconhecido, parcial); os sensores de ping, CPU, memória, disco e tráfego, e os canais destes três últimos (até 300 sensores por ciclo); `content=devices` para o inventário | Um usuário **read-only** com acesso de leitura aos grupos, e o **API token** dele (`pull.N.token`, vai como `apitoken`), ou `pull.N.user` e `pull.N.passhash` (ou `passhash_file`) nas versões sem token. |
| Prometheus | `/api/v1/alerts` (os que estão `firing`), `/api/v1/rules?type=alert` e, sem regra de alerta nenhuma, `up == 0` como o alerta "alvo fora do ar"; consultas instantâneas do node_exporter (CPU, memória, sistema de arquivos, rede, `up`); `/api/v1/targets` para o inventário | Nenhuma: a API só lê. `pull.N.token` é um bearer opcional, para um proxy com autenticação na frente. |
| Datadog | `/api/v1/monitor?group_states=alert,warn,no data` (os monitores em Alert, Warn ou No Data, um alerta por grupo); `/api/v1/query`, uma consulta por medida (`system.cpu.user`+`system.cpu.system`, `system.mem.pct_usable`, `system.disk.in_use`, por host), dos últimos 10 minutos; `/api/v1/hosts` para o inventário | A **API key** (`pull.N.api_key`) e uma **application key** com os escopos `monitors_read`, `metrics_read` e `hosts_read` (`pull.N.app_key`); `pull.N.site` é o do Datadog (`datadoghq.com` por omissão; `datadoghq.eu`, `us3.datadoghq.com`...). As medidas, no máximo a cada 5 minutos: o Datadog limita as consultas por hora. |

Sem as ferramentas de verdade, foi conferido contra servidores de mentira que respondem como
a documentação de cada API diz; os valores do PRTG lidos pelos canais (a memória e o disco em
porcentagem livre, o tráfego pelo valor mostrado) são os pontos a conferir num PRTG real.

## Verificações sintéticas

De dentro da filial, o coletor confere o que a filial usa, como um sensor do PRTG: um site,
a porta do ERP, um certificado, o DNS, o ping até o roteador, o servidor de e-mail. Cada
verificação é um `check.N.*`, com um rótulo (`name`), um tipo (`type`) e um alvo (`target`);
roda a cada `every` segundos (60 s por omissão, de 30 a 3600), com `timeout` de prazo (10 s,
de 1 a 60), num pequeno desvio aleatório para não baterem todas juntas, e no máximo 16 ao
mesmo tempo. Uma verificação lenta não segura as outras, nem as demais entradas.

| Tipo | O alvo | O que confere |
|---|---|---|
| `http` | a URL (`http://` ou `https://`) | o status (`expect_status`, 200-399 por omissão; `200` ou `200-299`), o texto que tem de estar no corpo (`expect_text`, no primeiro 1 MB) e o que não pode (`not_text`); segue redirecionamentos (`follow`, sim por omissão); `method` GET, HEAD ou POST; cabeçalhos (`header.X-Nome`); autenticação básica (`user`, `password` ou `password_file`, só ao mesmo servidor do alvo). Em https, também o certificado: recusado se não vale (salvo `insecure = yes`), e os dias que faltam decidem como no tipo tls |
| `tls` | `https://host[:porta]` ou `host[:porta]` (443) | os dias que faltam para vencer (`warn_days`, 21: aviso; `crit_days`, 7: crítico), a cadeia até uma autoridade pública ou da casa (`ca_file`, só da máquina), o nome (`expect_name`, por omissão o host); diz o emissor, o titular, os nomes e a versão do TLS |
| `tcp` | `host:porta` | a porta abre; com `expect_banner`, a primeira linha que o servidor manda tem o trecho |
| `dns` | o host | o nome resolve, pelo resolvedor do sistema, no registro `record` (A por omissão, ou AAAA); com `expect` (um IP ou uma lista com vírgulas), todo endereço que vier tem de estar na lista |
| `ping` | o host | `count` pacotes (3) pelo `ping` do sistema (sem privilégio): 100% de perda é crítico, perda parcial é aviso |
| `smtp`, `imap`, `pop3` | `host[:porta]` (25, 143, 110) | a saudação certa (`220`, `* OK`, `+OK`) e, com `expect_banner`, o trecho; nas portas 465, 993 e 995 a conversa é sob TLS, e o certificado é conferido como no tipo tls |
| `db` | `postgres://host[:porta]`, `redis://`, `mongodb://`, `mysql://` (ou `mariadb://`), `minio://` (portas 5432, 6379, 27017, 3306, 9000), sem usuário nem senha | o banco atende, no protocolo dele e sem senha (ver [Bancos de dados em contêineres](#bancos-de-dados-em-contêineres)) |

Cada vez que uma roda sai um fato `check.result` na fonte `observacao` (`check.source` muda;
`check.key` é a chave, por omissão a do coletor), com `resource_id` `check:<name>` e: `name`,
`check_type`, `target`, `ok`, `state` (`ok`, `warning`, `critical` ou `unknown`), `reason` quando não
está ok ("status 503", "texto esperado ausente", "timeout", "certificado vence em 5 dias",
"nome não confere", "cadeia inválida", "dns resolveu 1.2.3.4, esperado 5.6.7.8", "perda
100%"...), `response_ms`, e, por tipo: `status`, `size_bytes`, `redirects`, `final_url` e,
em https, `days_left` e `not_after` (http); `days_left`, `not_after`, `issuer`, `subject`,
`names`, `tls_version`, `chain_ok` (tls e e-mail sob TLS); `addresses` (dns); `loss_percent`,
`rtt_ms` (ping); `banner` (tcp e e-mail, a primeira linha, até 200 caracteres); `engine`,
`auth_required`, `version`, `connections`, `memory_mb`, `role`, `answer` (db, o que o banco dá).

`critical` é resposta do alvo (recusou, timeout, status errado, nome dele não resolve, 100% de
perda, certificado ruim). `unknown` (com `ok` falso e `reason` começando por "não deu para
medir") é a verificação que não pôde rodar nesta máquina: `ping` sem permissão (CAP_NET_RAW) ou
ausente, sem resolvedor de DNS, TLS indisponível ou mal configurado, falha interna do coletor.
Não diz nada do alvo, e as regras não devem contá-lo como queda.

O coletor não decide o que é incidente: são as regras do vigia. Para elas, o último estado
de cada verificação fica em `<dir>/checks.state.json`, e o fato traz `previous_state` e
`changed` (`unknown` é um estado como os outros; a primeira vez, sem estado anterior, `changed` é verdadeiro só quando não está ok).

```
# o site, com o texto da página de entrada
check.1.type          = http
check.1.name          = portal
check.1.target        = https://portal.cliente.com.br/login
check.1.expect_text   = Entrar
# a porta do ERP (o SQL Server dele)
check.2.type          = tcp
check.2.name          = erp-sql
check.2.target        = 10.0.0.5:1433
check.2.every         = 30
# o certificado do site, com aviso a 30 dias
check.3.type          = tls
check.3.name          = certificado-portal
check.3.target        = https://portal.cliente.com.br
check.3.warn_days     = 30
# o DNS da filial resolve o ERP para o endereço certo
check.4.type          = dns
check.4.name          = dns-erp
check.4.target        = erp.filial.local
check.4.expect        = 10.0.0.5
# o servidor de e-mail responde
check.5.type          = smtp
check.5.name          = correio
check.5.target        = mail.cliente.com.br:25
check.5.expect_banner = ESMTP
```

Os sim/não (`follow`, `insecure`) aceitam `yes`/`no`, `true`/`false` e `1`/`0`. Tudo se diz
também de longe, pela tela do vigia, menos os `*_file` (`password_file`, `ca_file`): ditos
no arquivo da máquina, valem para a verificação de mesmo número que vier de longe.

### Bancos de dados em contêineres

Com `db.discover = yes` (dito de longe, como as verificações), o coletor acha os bancos de dados
que rodam no Docker da máquina e os verifica sozinho. A cada `db.every` (60 s) ele pergunta ao
Docker pelo socket (`apm.docker_socket`, `GET /containers/json?all=1`) e acha os bancos pela
imagem (`postgres`, `pgvector`, `postgis`, `timescaledb`, `redis`, `valkey`, `keydb`, `mongo`,
`mysql`, `mariadb`, `percona`, `minio`, também com registro e etiqueta: `bitnami/postgresql:16`)
ou, numa imagem própria, por publicar na máquina a porta de um banco (5432, 6379, 27017, 3306).
Os contêineres de um pod ficam de fora.

Cada um é verificado no protocolo dele, pela rede, sem senha e sem mudar nada (nada de
`docker exec`, que subiria um processo a cada vez): primeiro no endereço do contêiner na rede
do Docker (ou `127.0.0.1`, na rede da máquina), e, se não conecta, na porta publicada.

| Banco | Como | Vivo | Não |
|---|---|---|---|
| Postgres | a mensagem de início, usuário `postgres` (como o `pg_isready`) | o pedido de senha, ou a entrada direta (com a versão); desligar no pedido de senha não deixa linha no log | 57P03, "starting up / shutting down / in recovery": crítico; 53300, conexões esgotadas: aviso |
| Redis, Valkey, KeyDB | `PING`, `INFO clients`, `INFO memory` | `PONG` (com `connections` e `memory_mb`), ou `NOAUTH` (`auth_required`) | `LOADING`, `MASTERDOWN`: aviso; `BUSY`: crítico |
| MongoDB | `hello` num OP_MSG (o que todo driver manda ao conectar) | a resposta, com o papel (`role`: `primary`, `secondary`, `standalone`, `mongos`, `arbiter`) | um membro de replica set sem papel (iniciando, recuperando): aviso |
| MySQL, MariaDB | a saudação (a versão) e uma entrada sem senha do usuário `vigia-coletor` | o acesso negado (1045), ou a entrada | 1040, conexões esgotadas: aviso; 1129, máquina bloqueada: crítico |
| MinIO | `GET /minio/health/live` | 200 | outro status |

No MySQL e no MariaDB a entrada vai até o acesso negado de propósito: fechar logo depois da
saudação contaria como erro de conexão, e depois de `max_connect_errors` vezes o servidor
bloquearia a máquina do coletor; o acesso negado não conta. Ele pode aparecer no log do banco
como uma entrada negada de `vigia-coletor`; para calar, crie esse usuário sem senha e sem
privilégio nenhum (`CREATE USER 'vigia-coletor'@'%'`), e a verificação passa a entrar e sair.

Cada verificação é um `check.result` como as de cima, com o nome `db-<contêiner>`, `check_type`
`db`, o alvo `<banco>://<endereço>` e, além dos campos do tipo, `container`, `project`,
`service` e `image`. O MongoDB vai a cada `db.mongo_every` (180 s): cada conexão dele vira duas
linhas no log dele. Um contêiner de banco que está em `restarting` no Docker é crítico
("contêiner reiniciando em laço (42 reinícios)", a conta vem do `RestartCount` do Docker), e um
que saiu com código diferente de zero também ("contêiner parado: Exited (137) 5 seconds ago"),
mesmo se já estava assim quando foi achado. Um parado com código 0 (parado de propósito por quem
opera a máquina) só aparece na lista, sem verificação. O estado de cada um fica em `<dir>/db.state.json`.

O que se achou vai no fato `docker.databases` (ao mudar, e de 10 em 10 minutos), para a tela
mostrar e oferecer: `docker` e `status` (como no `apm.docker`: "sem acesso ao Docker: reinstale
com Docker" quando falta o grupo `docker`) e, por banco, `container`, `engine`, `image`,
`project`, `service`, `found_by` (`image` ou `port`), `addresses`, `published_port`, `running`,
`check` (o nome da verificação), `checked` e `every`. Até 64 bancos.

```
db.discover   = yes
db.every      = 60            # de 30 a 3600
db.mongo_every = 180
db.timeout    = 5             # de 1 a 30, menor que os ritmos
db.exclude    = legado, teste-*   # não verifica (continua na lista, com checked = false)
```

`db.source` e `db.key` mudam a fonte (`observacao`) e a chave (a do coletor). O acesso ao
Docker é o mesmo do APM em Docker: o grupo `docker` e `AF_UNIX` na unidade. Um banco fora do
Docker se verifica com `check.N.type = db` e o alvo dele.

## Instalar

**O caminho curto.** Na console do vigia, no cliente, **Novo cliente** e depois **Instalar** dão uma linha de uso único (vale 1 hora e até 3 downloads), a colar no destino:

```sh
curl -fsSL https://<vigia>/i/<código>.sh | sudo sh      # Linux, com o APM da máquina se pedido
kubectl apply -f https://<vigia>/i/<código>.yaml        # Kubernetes
irm https://<vigia>/i/<código>.ps1 | iex                # Windows, num PowerShell de administrador
```

A linha já leva o endereço do vigia, a chave nova do coletor e a autoridade de certificados; o coletor se apresenta em segundos e o inventário aparece na tela. No Linux com APM, o script não carrega o Beyla e o perfilador (são centenas de megabytes): baixa-os do vigia com a chave do coletor, e o coletor confere o SHA-256 e a assinatura de cada um (`--verify-signature`) antes de instalar; na primeira vez, sobre Wi-Fi, isso leva alguns minutos. Medido num cliente novo, de ponta a ponta (coletor 0.9.2): cerca de 90 s até o inventário de uma máquina Linux e cerca de 2 min até as aplicações e o mapa no Kubernetes. Os pacotes abaixo servem a quem instala à mão.

- **Linux:** os pacotes `.deb` e `.rpm` de cada versão instalam o programa, a unidade do systemd (com usuário próprio e só a permissão de abrir portas baixas), os conectores e um arquivo de configuração de exemplo. A rotina de build instala o `.deb`, sobe o serviço e manda uma mensagem por ele a cada versão.
- **Contêiner:** `ghcr.io/andremarcelonunes/vigia-coletor`, para x86_64 e arm64, só com o binário. `packaging/Dockerfile` constrói a mesma imagem do código.
- **Windows:** o `.msi` (ou o `.zip`) de cada versão traz o programa, os conectores e `instalar-windows.ps1`, que registra o coletor como serviço do sistema (`--service`), com reinício automático. A rotina de build instala o MSI e o serviço num Windows de verdade a cada versão.
- **Os arquivos não são assinados.** A rotina assina os do Windows quando o certificado está nos segredos do repositório (`WINDOWS_CERT_PFX`, `WINDOWS_CERT_PASSWORD`); sem ele, o Windows avisa ao instalar. O binário do macOS não é assinado nem reconhecido pela Apple.

## Quem pode mandar, e quanto

```
allow = 10.0.0.0/8, 192.168.0.0/16     # de que redes se aceita; ou por entrada: syslog.allow, snmp.allow, email.allow
syslog.max_per_second = 200            # o teto de cada um que manda; também snmp.max_per_second
syslog.drop = keepalive, debug         # mensagens com estas palavras não são enviadas
```

O que vem de fora da lista é recusado na porta; quem passa do teto tem o excesso largado, e
os outros não pagam por ele. A linha de cada minuto conta os recusados (`denied`) e os
largados (`limited`).

**Dois coletores para o mesmo equipamento.** Cada evento de syslog e de trap sai com `dup`,
um identificador de quem mandou e do que mandou, igual em qualquer coletor que o receba. O
vigia, com `-ingest-dedup-field dup`, fica com uma cópia só. Não há um endereço único que
passe de um coletor ao outro: é o equipamento que manda para os dois.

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
  `snmp.names_file`, `snmp.mibs_dir` e as chaves que desligam um padrão (`discovery = no`)
  da máquina continuam valendo.

**O padrão roda sempre, a não ser que se desligue.** Um coletor gerido (com `collector.key`)
roda as entradas padrão junto do que lhe dizem, de longe ou no arquivo da máquina: o que vem
de longe acrescenta ao padrão, nunca o tira calado. Uma versão só com `apm.*` (a que o motor
escreve) ou com uma verificação sintética posta pela tela mantém as medidas, a ficha e a
descoberta. Cada entrada padrão só sai pela sua chave de desligar, dita de longe ou no arquivo
da máquina (a da máquina continua valendo depois que algo vem de longe, até de longe se dizer
a mesma chave):

| Entrada padrão | Ligada por padrão | Como desligar |
|---|---|---|
| Sinal de vida (`heartbeat.every = 30`, fonte `coletor`) | sim | `heartbeat = no` (ou `heartbeat.off = yes`) |
| Medidas da máquina (`host_metrics.every = 60`, fonte `observacao`) | sim (Linux, macOS, Windows) | `host_metrics = no` |
| Ficha da máquina (de hora em hora, com as medidas) | sim (Linux, macOS, Windows) | `host_inventory = no` (ou `host_inventory.every = 0`) |
| Dispositivos USB da máquina | sim, com as medidas ou a ficha | `host_usb = no` |
| Impressoras da máquina (CUPS, spooler) | sim, com as medidas ou a ficha | `host_printers = no` |
| Descoberta da rede (`discovery.every = 300`, fonte `observacao`) | sim, na rede da rota padrão (Linux, macOS, Windows) | `discovery = no` |

O que se diz de uma entrada padrão vale no lugar do padrão, chave por chave:
`discovery.network = 10.1.0.0/24` troca a rede inferida, `discovery.every = 600` o ritmo,
`discovery.snmp_community = coletor` a comunidade, sem precisar repetir a rede;
`host_metrics.every = 30`, o ritmo das medidas. A rede inferida é a da interface da rota
padrão, reduzida a `/24` quando é maior; se não se infere (sem rota padrão, ou uma rede que não
é privada) e nenhuma é dita, não há descoberta, e os ajustes dela são ignorados sem recusar a
versão. A cada configuração aplicada o log diz o que roda, por exemplo `running the defaults
alongside what was told: the heartbeat, host metrics, host inventory, host USB, host printers,
discovery of 192.168.0.0/24`, e o que está desligado. Um coletor que não é gerido de longe não
tem padrão: roda só o que o arquivo dele diz.

A comunidade SNMP dita sozinha (`discovery.snmp_community`, sem rede nem ritmo) é aceita: vale sobre a rede inferida. No Linux o índice de cada interface vem de `/sys/class/net`, e não de uma chamada ao kernel que o `RestrictAddressFamilies` da unidade do systemd barra no binário estático (musl).

## Limites

- **A troca de configuração para e sobe as entradas.** A fila em disco não se perde, mas o
  que chegar por UDP durante a troca (uma fração de segundo) se perde.
- **O que vem de longe pode ter senhas de SNMP.** No vigia, fica cifrado se ele tiver a chave (`-secret-key-file`), e só quem pode alterar o lê. No coletor, fica em `dir/remote.conf`, em texto, num arquivo que só o usuário do coletor lê.
- **Trocar o próprio programa** só onde a máquina deixou (`collector.allow = update`), e só por um programa assinado pela chave de lançamento. O coletor confere, nesta ordem, a assinatura (que o vigia repassa em `X-Vigia-Collector-Program-Signature`) com a chave compilada nele (`packaging/lancamento.pub`) ou com a da máquina (`collector.update_key_file`, só no arquivo dela), o SHA-256 que o vigia diz, e que o programa novo roda e é a versão pedida. Um programa que não confere é recusado ("the program offered is not signed by the release key") e o motivo aparece na tela do vigia. Onde o arquivo em uso pode ser escrito (uma instalação à mão, em `/usr/local/bin`), o novo toma o lugar dele. Onde não pode (o do pacote, em `/usr/bin`), o novo vai para `dir/program/` (`vigia-coletor-<versão>`, a assinatura ao lado, e `current` com o nome do que vale; ficam as duas versões mais novas), e o instalado, ao subir, passa o bastão a ele: confere de novo a assinatura e que a versão é mais nova que a sua, sobe-o como processo filho com os mesmos argumentos, repassa a parada e espera. Se o novo cai nos primeiros 60 segundos duas vezes seguidas, vai para `dir/program/failed`, não é buscado de novo (o vigia fica sabendo em `status.error`), e o bastão volta à versão anterior ou ao instalado. Um pacote novo instalado por cima apaga `dir/program/`. O `--check` que a unidade do systemd roda antes de subir (`ExecStartPre`) também é do programa que vai rodar: o instalado, mais velho, passa a conferência à versão que receberia o bastão (`conferida pela versão ...`), e uma chave que ele não conhece é só aviso ao conferir (`aviso: ... não é uma chave da versão ...`), nunca a razão de o serviço não subir; a configuração continua sendo julgada inteira por quem roda. Isso vale a partir de um instalado 0.9.8: um instalado mais velho ainda recusa no `--check` uma chave nova posta no arquivo da máquina, e a correção é reinstalar o pacote (ou rodar o instalador de novo), que põe o programa novo como o instalado. No contêiner da imagem (Kubernetes, `collector.allow = update` nos arquivos de `packaging/kubernetes`) é o mesmo caminho: a raiz é só de leitura, então o novo (o binário estático, como o da imagem) vai para `dir/program/`, no volume de estado; o coletor sobe de novo no mesmo processo (exec) e o da imagem passa o bastão a ele, sem o contêiner sair nem contar uma reinicialização. Como PID 1, o da imagem trata o TERM (o kernel não entrega ao PID 1 um sinal sem tratador) e para pela fila, ou repassa ao filho. Um pod recriado começa do da imagem e baixa de novo. No Windows o serviço (`--service`) passa o bastão do mesmo jeito: o filho roda como programa de console, sem `--service`, na conta do serviço, e a parada pedida ao serviço chega a ele como CTRL_BREAK (terminado se não sai em 10 segundos); onde o serviço pode escrever o próprio programa (`%ProgramData%\vigia-coletor\vigia-coletor.exe`, do instalador), o novo toma o lugar dele, e o Windows sobe o serviço de novo.
- A gestão de longe foi testada com um coletor e um vigia de verdade nesta máquina, inclusive a troca do programa; não através de um proxy.

- **Os testes rodam em Linux, Windows e macOS** a cada mudança (`.github/workflows/ci.yml`), e uma etiqueta de versão publica os binários, os pacotes e a imagem. Como serviço, o coletor sobe a cada versão no Linux e no Windows da rotina de build. Com equipamentos de verdade, ainda não rodou.
- **INFORM de SNMP v3:** o coletor é a autoridade, com identificador próprio (guardado em `dir/snmp.engine`) e relógio. Quem manda pergunta antes quem ele é; um INFORM assinado com o relógio fora de 150 s é recusado e corrigido. Testado contra o `snmpinform` do net-snmp, não contra equipamentos.
- **Uma trap de SNMP v3 não é protegida contra repetição**: numa trap quem manda é a autoridade do relógio, e o coletor não tem como conferi-lo. Uma trap capturada na rede pode ser reenviada. Um INFORM v3 assinado é protegido.
- **AES-192 e AES-256 só com SHA-224 ou maior.** As extensões que esticam a chave de um resumo curto não são padrão e não foram feitas.
- **A leitura de MIBs não é um compilador.** Tira dos arquivos o nome e o lugar de cada notificação e de cada variável, e o que os números de uma variável querem dizer. Não lê descrições nem confere os tipos. Se uma notificação é a ida ou a volta é adivinhado pelo nome (`...Down`/`...Up`, `...Failed`/`...Ok`); onde o palpite erra, o arquivo de nomes (`snmp.names_file`) corrige.
- **O journal do systemd entra por um comando** (`journalctl`), não pela biblioteca do sistema. Com `--cursor-file` ele continua de onde parou. O que é ruído conhecido fica na máquina: `exec.N.exclude = kauditd_printk_skb, missed beacons` derruba as linhas com qualquer dessas palavras antes de `exec.N.match` escolher as que seguem (`file.N.exclude` faz o mesmo num arquivo). O script `eventos-windows.ps1` continua no pacote, para quem prefere o comando à API.
- **Os conectores prontos saíram da documentação de cada ferramenta.** Os de Nagios e SolarWinds são testados com dados de exemplo e um servidor de mentira; os de vCenter e SCOM, com consultas simuladas, nos dois PowerShell. Nenhum rodou contra a ferramenta de verdade. Os de vCenter e SCOM pedem PowerShell e o módulo da ferramenta; os outros, Python 3.
- **TLS na entrada:** com `tls.cert_file` e `tls.key_file`, o syslog é aceito sob TLS em `syslog.tls` (RFC 5425) e o e-mail aceita `STARTTLS`. Com `tls.client_ca_file`, só entra quem mostra um certificado assinado por aquelas autoridades. Não há senha de SMTP nem a porta de TLS direto (465). A chave é RSA, ECDSA ou Ed25519, sem senha. Testado contra o `openssl s_client` e o `smtplib` do Python.
- **O proxy foi testado com um proxy de mentira, em HTTP.** O túnel para HTTPS e o
  certificado da casa não foram testados contra um proxy ou um servidor de verdade.
- **UDP não tem garantia.** Medido nesta máquina, em laço local, com syslog: 200 mil mensagens por segundo, sustentadas, sem perda, com 10 MB de memória. Numa rajada de 500 mil por segundo, 17% se perderam antes de o coletor ler. O coletor pede ao sistema um buffer de recepção de 16 MB em cada porta UDP; no Linux o sistema só dá o que `net.core.rmem_max` deixa, e o coletor avisa quando recebe menos de 1 MB.
- Não foi testado contra equipamentos de verdade. O SNMP (v2c e v3) foi testado contra o
  `snmptrap` do net-snmp, e o e-mail contra a biblioteca SMTP do Python; o resto, contra
  pacotes montados nos testes.

## Lançar uma versão assinada

O coletor só aceita do vigia um programa assinado pela chave de lançamento (Ed25519), e o vigia
só oferece um programa que tem a assinatura ao lado. A chave privada fica offline, com quem
lança; a pública está em `packaging/lancamento.pub` e é compilada no coletor.

```sh
packaging/gerar-chave.sh ~/chave-offline          # uma vez: lancamento.key (offline) e lancamento.pub
cp ~/chave-offline/lancamento.pub packaging/      # a pública que vai compilada (trocá-la pede um pacote novo)
packaging/assinar.sh ~/chave-offline/lancamento.key dist/0.9.0   # o último passo: um .sig ao lado de cada vigia-coletor-*
```

Os dois scripts pedem um OpenSSL 3. O `openssl` do macOS é o LibreSSL, que não tem Ed25519: lá,
`OPENSSL=$(brew --prefix openssl@3)/bin/openssl packaging/assinar.sh ...`. A chave de
`packaging/lancamento.pub` de hoje é de desenvolvimento; a de lançamento troca-a antes da
primeira versão assinada. Num laboratório, a máquina pode aceitar outra chave com
`collector.update_key_file` (a pública, em base64) e assinar com a privada dela.

### De onde vêm o Beyla e o perfilador no Linux

O instalador de Linux com APM baixa `beyla-linux-<x86_64|arm64>` e `perfilador-linux-<x86_64|arm64>`,
cada um com o seu `.sig`, da prateleira do vigia (`GET /collectors/{nome}/program?program=beyla|perfilador`).
A rotina os produz nas mesmas versões que o manifesto de Kubernetes fixa (Beyla 3.46.0, perfilador
0.166.0), no trabalho `apm`: o Beyla vem do tarball do lançamento no GitHub, conferido com o SHA-256 que o
GitHub publica; o perfilador não tem lançamento com binário, e sai da imagem multi-arquitetura
`otel/opentelemetry-collector-ebpf-profiler:0.166.0`, fixada pelo resumo (digest), com o programa de
entrada copiado da imagem (o resumo vai no `perfilador-linux-<arq>.origem.txt`). Os dois saem com o SHA-256 e o
SBOM, nos artefatos `vigia-coletor-apm-<arq>` e, numa etiqueta, no lançamento. Para a prateleira, copie-os para o
diretório de `-collector-programs` ao lado dos `vigia-coletor-*` e rode `packaging/assinar.sh`, que assina
também esses; o vigia só os oferece com o `.sig` ao lado.

## SBOM

Cada versão traz a lista de todos os componentes que entrega (SBOM, CycloneDX em JSON), para a
equipe de segurança do cliente. Estão junto dos binários, nos artefatos de cada rodada da rotina
e, numa etiqueta de versão, no lançamento do GitHub:

- `vigia-coletor-<sistema>-<arquitetura>.cdx.json`: o programa (as dependências do Rust do alvo);
- `vigia-coletor-image-<amd64|arm64>.cdx.json`: a imagem de contêiner publicada;
- `beyla-3.46.0-<arq>.cdx.json` e `opentelemetry-collector-ebpf-profiler-0.166.0-<arq>.cdx.json`:
  as imagens de terceiros que o manifesto de APM manda rodar.

A imagem publicada também leva o SBOM atestado no registro, quando o repositório aceita atestados.
Para conferir, ou ver o que há de vulnerável nelas:

```sh
cyclonedx validate --input-file vigia-coletor-linux-x86_64.cdx.json --fail-on-errors
syft convert vigia-coletor-linux-x86_64.cdx.json -o table      # a lista, em tabela
grype sbom:vigia-coletor-linux-x86_64.cdx.json                  # as vulnerabilidades conhecidas
```

O vigia que tem o diretório de `-collector-programs` com esses arquivos ao lado dos programas os
serve em `GET /collectors/program/sbom?os=linux&arch=x86_64`. `packaging/assinar.sh` assina também
os `*.cdx.json` do diretório da versão.

## Desenvolver

```sh
cargo test              # unidade e ponta a ponta (um vigia de mentira, pacotes de verdade)
cargo build --release
```

As camadas apontam para dentro, como no vigia: `syslog`, `snmp`, `json` e `event` não
conhecem rede nem disco; `sink` é a porta de saída e `spool` a fila; `run` junta tudo; só
`main` sabe que o destino é HTTP. As dependências são o cliente HTTP (`ureq`), as bibliotecas de TLS que ele já usa e, para conferir a assinatura de um programa novo, `ed25519-dalek`.
