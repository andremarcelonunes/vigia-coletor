# Conector do System Center Operations Manager: pergunta quais alertas estão abertos.
#
# Roda num servidor de gerenciamento do SCOM (ou numa máquina com o console instalado), pelo
# vigia-coletor, com a conta do serviço do coletor tendo o papel de operador só de leitura:
#
#   exec.1.name    = scom
#   exec.1.command = powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\vigia-coletor\conectores\scom.ps1" -State C:\ProgramData\vigia-coletor\scom.json
#   exec.1.source  = comando
#
# Só os alertas com estado de resolução diferente de "Closed" (255) contam como ativos; um
# alerta fechado no SCOM sai como recuperado.
#
# Escrito a partir da documentação do módulo OperationsManager; não foi rodado contra um
# SCOM de verdade.
param(
  [string]$ManagementServer = 'localhost',
  [string]$State = '',
  [int]$Every = 60,
  # Só alertas desta gravidade ou mais grave: Error, Warning ou Information.
  [ValidateSet('Error', 'Warning', 'Information')][string]$MinSeverity = 'Warning',
  [switch]$Once,
  # Para conferir o conector sem um SCOM: um arquivo JSON com a lista de alertas de uma consulta.
  [string]$Simulated = ''
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'comum.ps1')

$rank = @{ Error = 2; Warning = 1; Information = 0 }

# O que cada alerta aberto vira. A gravidade e a prioridade do SCOM dão a prioridade.
function ConvertTo-VigiaAlerts($Alerts) {
  $now = @{}
  foreach ($a in $Alerts) {
    if ([int]$a.ResolutionState -eq 255) { continue }
    $severity = "$($a.Severity)"
    if (-not $rank.ContainsKey($severity) -or $rank[$severity] -lt $rank[$MinSeverity]) { continue }
    $priority = switch ($severity) {
      'Error' { if ("$($a.Priority)" -eq 'High') { 'P1' } else { 'P2' } }
      'Warning' { 'P3' }
      default { 'P4' }
    }
    $where = if ($a.NetbiosComputerName) { "$($a.NetbiosComputerName)" } else { "$($a.MonitoringObjectDisplayName)" }
    $now["scom-$($a.Id)"] = @{ tool = 'scom'; priority = $priority; service = $where; scope = "$($a.MonitoringObjectDisplayName)"; title = "$($a.Name): $($a.MonitoringObjectDisplayName)" }
  }
  return $now
}

if ($Simulated) {
  $query = { ConvertTo-VigiaAlerts (Get-Content -Raw -Path $Simulated -Encoding UTF8 | ConvertFrom-Json) }
} else {
  Import-Module OperationsManager
  $query = {
    if (-not (Get-SCOMManagementGroupConnection | Where-Object { $_.IsActive })) { New-SCOMManagementGroupConnection -ComputerName $ManagementServer | Out-Null }
    ConvertTo-VigiaAlerts (Get-SCOMAlert -Criteria 'ResolutionState <> 255' | Select-Object Id, Name, Severity, Priority, ResolutionState, NetbiosComputerName, MonitoringObjectDisplayName)
  }
}
Invoke-VigiaLoop -Query $query -State $State -Every $Every -Once:$Once
