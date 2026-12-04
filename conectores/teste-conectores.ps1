# Os testes dos conectores em PowerShell, com as consultas simuladas por arquivos:
#   pwsh -NoProfile -File conectores/teste-conectores.ps1
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$dir = Join-Path ([IO.Path]::GetTempPath()) "vigia-conectores-$PID"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$shell = (Get-Process -Id $PID).Path
$failed = 0
function Assert($Condition, [string]$What) {
  if (-not $Condition) { Write-Output "FALHOU: $What"; $script:failed++ } else { Write-Output "ok: $What" }
}
function Run([string]$Script, [string[]]$More) {
  $out = & $shell -NoProfile -File (Join-Path $here $Script) @More -Once
  if ($LASTEXITCODE -ne 0) { throw "$Script saiu com $LASTEXITCODE" }
  return @($out | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
}
function Poll([string]$Name, $Items) {
  $path = Join-Path $dir $Name
  [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject @($Items) -Depth 4))
  return $path
}

# --- vCenter
$state = Join-Path $dir 'vcenter.json'
$first = Poll 'vc1.json' @(
  @{ Key = 'alarm-8.host-21'; OverallStatus = 'red'; Acknowledged = $false; AlarmName = 'Host connection and power state'; EntityName = 'esx-07'; EntityType = 'HostSystem' },
  @{ Key = 'alarm-3.vm-90'; OverallStatus = 'yellow'; Acknowledged = $false; AlarmName = 'Virtual machine CPU usage'; EntityName = 'app-12'; EntityType = 'VirtualMachine' },
  @{ Key = 'alarm-5.ds-4'; OverallStatus = 'red'; Acknowledged = $true; AlarmName = 'Datastore usage on disk'; EntityName = 'ds-prod'; EntityType = 'Datastore' },
  @{ Key = 'alarm-9.vm-1'; OverallStatus = 'green'; Acknowledged = $false; AlarmName = 'x'; EntityName = 'y'; EntityType = 'VirtualMachine' })
$got = Run 'vcenter.ps1' @('-Simulated', $first, '-State', $state)
Assert ($got.Count -eq 2) "vcenter: os dois alarmes abertos e não reconhecidos ($($got.Count))"
$host7 = $got | Where-Object { $_.monitor_id -eq 'vcenter-alarm-8.host-21' }
Assert ($host7.status -eq 'triggered' -and $host7.priority -eq 'P2' -and $host7.tool -eq 'vcenter' -and $host7.service -eq 'esx-07' -and $host7.scope -eq 'HostSystem:esx-07' -and $host7.title -eq 'Host connection and power state: esx-07') 'vcenter: o alarme vermelho como evento'
Assert (@(Run 'vcenter.ps1' @('-Simulated', $first, '-State', $state)).Count -eq 0) 'vcenter: a mesma consulta de novo não diz nada'
$second = Poll 'vc2.json' @(@{ Key = 'alarm-3.vm-90'; OverallStatus = 'red'; Acknowledged = $false; AlarmName = 'Virtual machine CPU usage'; EntityName = 'app-12'; EntityType = 'VirtualMachine' })
$got = Run 'vcenter.ps1' @('-Simulated', $second, '-State', $state)
Assert ($got.Count -eq 2 -and $got[0].status -eq 'triggered' -and $got[0].priority -eq 'P2' -and $got[1].status -eq 'recovered' -and $got[1].monitor_id -eq 'vcenter-alarm-8.host-21' -and $got[1].title -eq 'Host connection and power state: esx-07') 'vcenter: o que piorou dispara de novo, e o que sumiu se recupera'
Assert (@(Run 'vcenter.ps1' @('-Simulated', $first, '-WithAcknowledged')).Count -eq 3) 'vcenter: com os reconhecidos, e sem estado, diz os três'

# --- SCOM
$state = Join-Path $dir 'scom.json'
$first = Poll 'sc1.json' @(
  @{ Id = 'a1'; Name = 'Health Service Heartbeat Failure'; Severity = 'Error'; Priority = 'High'; ResolutionState = 0; NetbiosComputerName = 'SRV-APP-01'; MonitoringObjectDisplayName = 'SRV-APP-01.acme.local' },
  @{ Id = 'a2'; Name = 'Logical Disk Free Space is low'; Severity = 'Warning'; Priority = 'Normal'; ResolutionState = 0; NetbiosComputerName = ''; MonitoringObjectDisplayName = 'C:' },
  @{ Id = 'a3'; Name = 'Something to know'; Severity = 'Information'; Priority = 'Low'; ResolutionState = 0; NetbiosComputerName = 'SRV-X'; MonitoringObjectDisplayName = 'SRV-X' },
  @{ Id = 'a4'; Name = 'Already closed'; Severity = 'Error'; Priority = 'High'; ResolutionState = 255; NetbiosComputerName = 'SRV-Y'; MonitoringObjectDisplayName = 'SRV-Y' })
$got = Run 'scom.ps1' @('-Simulated', $first, '-State', $state)
Assert ($got.Count -eq 2) "scom: os dois abertos de aviso para cima ($($got.Count))"
$hb = $got | Where-Object { $_.monitor_id -eq 'scom-a1' }
Assert ($hb.priority -eq 'P1' -and $hb.tool -eq 'scom' -and $hb.service -eq 'SRV-APP-01' -and $hb.title -eq 'Health Service Heartbeat Failure: SRV-APP-01.acme.local') 'scom: o erro de prioridade alta como evento'
Assert (($got | Where-Object { $_.monitor_id -eq 'scom-a2' }).service -eq 'C:') 'scom: sem nome de máquina, vale o do objeto'
$second = Poll 'sc2.json' @(@{ Id = 'a1'; Name = 'Health Service Heartbeat Failure'; Severity = 'Error'; Priority = 'High'; ResolutionState = 255; NetbiosComputerName = 'SRV-APP-01'; MonitoringObjectDisplayName = 'SRV-APP-01.acme.local' })
$got = Run 'scom.ps1' @('-Simulated', $second, '-State', $state)
Assert ($got.Count -eq 2 -and ($got | Where-Object { $_.status -ne 'recovered' }).Count -eq 0) 'scom: fechado no SCOM, sai como recuperado'
Assert (@(Run 'scom.ps1' @('-Simulated', $first, '-MinSeverity', 'Information')).Count -eq 3) 'scom: com a gravidade mínima mais baixa, entra o de informação'

Remove-Item -Recurse -Force $dir
if ($failed -gt 0) { throw "$failed teste(s) falharam" }
Write-Output 'todos os testes dos conectores passaram'
