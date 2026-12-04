# Acompanha o log de eventos do Windows e escreve cada evento novo como uma linha de JSON.
# O vigia-coletor roda este script e transforma cada linha num evento:
#
#   exec.1.name    = eventos
#   exec.1.command = powershell -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\vigia-coletor\eventos-windows.ps1"
#   exec.1.source  = windows
#   exec.1.key     = vgk_...
#
# -Logs: os logs a acompanhar. -MaxLevel: 1 crítico, 2 erro, 3 aviso (padrão), 4 informação.
param(
  [string[]]$Logs = @('System', 'Application'),
  [int]$MaxLevel = 3,
  [int]$Every = 5
)
$since = Get-Date
while ($true) {
  $now = Get-Date
  try {
    Get-WinEvent -FilterHashtable @{ LogName = $Logs; Level = 1..$MaxLevel; StartTime = $since; EndTime = $now } -ErrorAction Stop |
      Sort-Object TimeCreated | ForEach-Object {
        # Só a primeira linha da mensagem: o resto é o detalhe, que fica no próprio Windows.
        $texto = if ($_.Message) { ($_.Message -split "`r?`n")[0] } else { '' }
        [pscustomobject]@{
          host     = $_.MachineName
          log      = $_.LogName
          provider = $_.ProviderName
          id       = $_.Id
          level    = $_.Level
          message  = $texto
          record   = $_.RecordId
          time     = $_.TimeCreated.ToUniversalTime().ToString('o')
        } | ConvertTo-Json -Compress
      }
  } catch {
    # "Nenhum evento encontrado" é o caso comum, não um erro.
    if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { [Console]::Error.WriteLine($_.Exception.Message) }
  }
  [Console]::Out.Flush()
  $since = $now
  Start-Sleep -Seconds $Every
}
