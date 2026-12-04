# Conector do VMware vCenter: pergunta quais alarmes estão disparados, em todo o inventário.
#
# O vCenter não envia alarmes por webhook sem um script em cada regra; este conector os busca.
# Roda numa máquina Windows ou Linux com PowerShell e o módulo VMware.PowerCLI, pelo
# vigia-coletor:
#
#   exec.1.name    = vcenter
#   exec.1.command = pwsh -NoProfile -File /usr/share/vigia-coletor/conectores/vcenter.ps1 -Server vcenter.empresa.com -State /var/lib/vigia-coletor/vcenter.json
#   exec.1.source  = comando
#
# O usuário e a senha vêm do ambiente (VCENTER_USER, VCENTER_PASSWORD), e não da linha de
# comando, que qualquer um na máquina vê. Um usuário só de leitura basta.
#
# Escrito a partir da documentação do PowerCLI; não foi rodado contra um vCenter de verdade.
param(
  [string]$Server,
  [string]$State = '',
  [int]$Every = 60,
  [switch]$WithAcknowledged,
  [switch]$Once,
  # Para conferir o conector sem um vCenter: um arquivo JSON com a lista de alarmes de uma consulta.
  [string]$Simulated = ''
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'comum.ps1')

# O que cada alarme disparado vira: vermelho é grave, amarelo é aviso.
function ConvertTo-VigiaAlarms($Triggered) {
  $now = @{}
  foreach ($a in $Triggered) {
    if ($a.Acknowledged -and -not $WithAcknowledged) { continue }
    $priority = switch ("$($a.OverallStatus)") { 'red' { 'P2' } 'yellow' { 'P3' } default { $null } }
    if (-not $priority) { continue }
    $now["vcenter-$($a.Key)"] = @{ tool = 'vcenter'; priority = $priority; service = "$($a.EntityName)"; scope = "$($a.EntityType):$($a.EntityName)"; title = "$($a.AlarmName): $($a.EntityName)" }
  }
  return $now
}

if ($Simulated) {
  $query = { ConvertTo-VigiaAlarms (Get-Content -Raw -Path $Simulated -Encoding UTF8 | ConvertFrom-Json) }
} else {
  if (-not $Server) { throw 'diga o servidor: -Server vcenter.empresa.com' }
  if (-not $env:VCENTER_USER) { throw 'diga o usuário e a senha em VCENTER_USER e VCENTER_PASSWORD' }
  Import-Module VMware.VimAutomation.Core
  $names = @{}
  $query = {
    if (-not $global:DefaultVIServers -or -not ($global:DefaultVIServers | Where-Object { $_.Name -eq $Server -and $_.IsConnected })) {
      $password = ConvertTo-SecureString $env:VCENTER_PASSWORD -AsPlainText -Force
      Connect-VIServer -Server $Server -Credential (New-Object Management.Automation.PSCredential($env:VCENTER_USER, $password)) | Out-Null
    }
    # A pasta raiz junta os alarmes disparados de tudo o que está abaixo dela.
    $root = Get-View -Id (Get-View ServiceInstance).Content.RootFolder -Property TriggeredAlarmState
    $triggered = foreach ($s in $root.TriggeredAlarmState) {
      # O nome do alarme e o do objeto são buscados uma vez e lembrados.
      foreach ($ref in @($s.Alarm, $s.Entity)) {
        if (-not $names.ContainsKey("$ref")) {
          $view = Get-View -Id $ref -Property $(if ($ref.Type -eq 'Alarm') { 'Info.Name' } else { 'Name' })
          $names["$ref"] = if ($ref.Type -eq 'Alarm') { $view.Info.Name } else { $view.Name }
        }
      }
      [pscustomobject]@{ Key = $s.Key; OverallStatus = "$($s.OverallStatus)"; Acknowledged = [bool]$s.Acknowledged; AlarmName = $names["$($s.Alarm)"]; EntityName = $names["$($s.Entity)"]; EntityType = $s.Entity.Type }
    }
    ConvertTo-VigiaAlarms $triggered
  }
}
Invoke-VigiaLoop -Query $query -State $State -Every $Every -Once:$Once
