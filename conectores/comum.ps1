# O que os conectores em PowerShell têm em comum: lembrar o que já foi dito, e dizer só o que
# mudou. Um conector consulta uma ferramenta de tempos em tempos e escreve uma linha de JSON
# por alerta que mudou: "triggered" quando aparece, "recovered" quando some. O vigia-coletor
# roda o conector (exec.N.command) e envia cada linha à fonte "comando".

function Read-VigiaState([string]$Path) {
  # Os alertas ativos na última consulta: identificador -> o que foi dito dele.
  $state = @{}
  if ($Path -and (Test-Path $Path)) {
    try {
      $read = Get-Content -Raw -Path $Path -Encoding UTF8 | ConvertFrom-Json
      foreach ($p in $read.PSObject.Properties) {
        $alert = @{}
        foreach ($f in $p.Value.PSObject.Properties) { $alert[$f.Name] = $f.Value }
        $state[$p.Name] = $alert
      }
    } catch { $state = @{} }
  }
  return $state
}

function Write-VigiaState([string]$Path, [hashtable]$State) {
  if (-not $Path) { return }
  $beside = "$Path.novo"
  [IO.File]::WriteAllText($beside, ($State | ConvertTo-Json -Depth 4 -Compress), (New-Object Text.UTF8Encoding $false))
  Move-Item -Force -Path $beside -Destination $Path
}

function Write-VigiaLine([hashtable]$Alert, [string]$Key, [string]$Status) {
  $line = [ordered]@{ tool = $Alert.tool; status = $Status; monitor_id = $Key; priority = $Alert.priority; service = $Alert.service; scope = $Alert.scope; title = $Alert.title }
  [Console]::Out.WriteLine(($line | ConvertTo-Json -Compress))
}

function Write-VigiaChanges([hashtable]$Before, [hashtable]$Now) {
  # O que apareceu ou mudou de gravidade, e depois o que sumiu.
  foreach ($key in ($Now.Keys | Sort-Object)) {
    if (-not $Before.ContainsKey($key) -or $Before[$key].priority -ne $Now[$key].priority) { Write-VigiaLine $Now[$key] $key 'triggered' }
  }
  foreach ($key in ($Before.Keys | Sort-Object)) {
    if (-not $Now.ContainsKey($key)) { Write-VigiaLine $Before[$key] $key 'recovered' }
  }
  [Console]::Out.Flush()
}

function Invoke-VigiaLoop([scriptblock]$Query, [string]$State, [int]$Every, [switch]$Once) {
  # Consulta para sempre. Uma consulta que falha não apaga nada: é dita no erro padrão, e a
  # próxima recomeça de onde a última boa parou.
  $before = Read-VigiaState $State
  while ($true) {
    $now = $null
    try { $now = & $Query } catch { [Console]::Error.WriteLine("a consulta falhou: $($_.Exception.Message)") }
    if ($null -ne $now) {
      Write-VigiaChanges $before $now
      Write-VigiaState $State $now
      $before = $now
    }
    if ($Once) { return }
    Start-Sleep -Seconds $Every
  }
}
