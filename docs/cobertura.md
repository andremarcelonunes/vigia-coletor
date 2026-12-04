# O que o coletor captura, na prática

O coletor captura o que um equipamento ou sistema consegue **avisar** por syslog, trap
SNMP, e-mail, arquivo de log ou log de eventos do Windows, e o que os conectores prontos
buscam em ferramentas que não avisam. Isso cobre quase toda a infraestrutura de tecnologia
de qualquer setor. O que ele não faz é falar os protocolos próprios de cada indústria.

> **Esta lista vem do que esses equipamentos sabem enviar, não de testes com eles.** O
> coletor foi testado contra o net-snmp, o `openssl`, a biblioteca SMTP do Python e o
> Windows da rotina de build; contra equipamento de produção, ainda não. Os conectores de
> vCenter, SCOM, SolarWinds e Nagios saíram da documentação de cada ferramenta.

## O que é comum a todos os setores

| O que captura | Por onde entra |
|---|---|
| Queda de link, de porta, de vizinhança BGP ou OSPF em roteadores e switches | traps SNMP e syslog |
| Túnel VPN caído, failover, bloqueios em firewalls | syslog |
| Fonte, ventilador, temperatura, disco e RAID em servidores (iDRAC, iLO e semelhantes) | traps SNMP |
| Nobreak em bateria, bateria fraca, temperatura de sala | traps SNMP |
| Falha de volume ou de controladora em storage | traps SNMP e e-mail |
| Serviço do Windows que parou, erro de disco, falha de Active Directory | log de eventos do Windows |
| Serviço do Linux que falhou | journal do systemd |
| Erros de aplicação | arquivos de log, pelas palavras pedidas |
| Backup que falhou, alerta de fornecedor, aviso da operadora | e-mail |
| Alarmes do vCenter, do SCOM, do SolarWinds e do Nagios | conectores prontos, em `conectores/` |

## Por setor

| Setor | O que dá para capturar | O que fica de fora |
|---|---|---|
| **Bancos e financeiras** | Rede de agências, links de operadora, firewalls, caixas eletrônicos que mandam trap ou syslog, servidores, mainframe por syslog ou e-mail | Mensageria financeira (ISO 8583, SWIFT, SPB): só se o sistema gerar log ou e-mail |
| **Telecom e provedores** | Roteadores de núcleo e de borda, OLTs, rádios, DWDM, energia de site: quase tudo fala SNMP e syslog. É o setor em que o coletor mais rende | Gerência de CPE por TR-069, telemetria por streaming (gNMI), registros de chamada |
| **Varejo** | Links e Wi-Fi de loja, servidor de loja, ponto de venda que escreve em arquivo ou no log do Windows, nobreak | Protocolos de pagamento e TEF, a não ser pelo log |
| **Saúde** | Rede, servidores, storage de imagens (PACS), nobreaks, climatização da sala de servidores | Mensagens clínicas (HL7, DICOM) e equipamentos médicos |
| **Indústria e manufatura** | A parte de tecnologia da planta: switches industriais, firewalls, servidores do supervisório (SCADA) pelo log do Windows, nobreaks | O chão de fábrica: Modbus, OPC UA, Profinet, CLPs |
| **Energia e utilities** | A rede de telecom das subestações, roteadores, rádios, servidores do centro de operação | IEC 61850, DNP3, IEC 104 |
| **Data centers e nuvem privada** | Praticamente tudo: rede, servidores, storage, energia, refrigeração, virtualização | Redfish por consulta, IPMI |
| **Governo e educação** | Rede de campus, Wi-Fi, servidores, e-mail de sistemas antigos | Nada específico do setor |
| **Logística e transporte** | Rede de pátio e de armazém, coletores de dados e impressoras com SNMP, servidores do sistema de armazém pelo log | Telemetria de frota, protocolos de automação |

## Os dois limites que valem para todos

1. **Ele recebe, não pergunta.** O coletor não consulta o equipamento de tempos em tempos:
   não faz polling de SNMP nem ping. Captura o que o equipamento decide avisar. Para o
   aparelho que só responde quando perguntado, quem pergunta é a ferramenta de monitoração
   que o cliente já tem, e o vigia recebe dela, por webhook ou por um conector.
2. **Os protocolos de operação industrial ficam de fora.** Para chão de fábrica,
   subestação ou equipamento médico é preciso um gateway que converta para syslog ou SNMP
   (muitos fabricantes têm um), ou um conector novo: um script que consulta e escreve uma
   linha por alerta, que o coletor roda (`exec.N.command`).

## Por onde começar

Telecom e data center são os setores mais naturais: quase tudo neles já fala o que o
coletor entende. Indústria e energia são os mais trabalhosos, porque o que interessa lá
está justamente nos protocolos que ele não fala; neles, o coletor cobre a infraestrutura
de tecnologia em volta da operação, e não a operação.
