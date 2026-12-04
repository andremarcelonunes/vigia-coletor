# Instala o vigia-coletor como serviço do Windows. Rode num PowerShell de administrador:
#   .\instalar-windows.ps1 -Binario .\vigia-coletor-windows-x86_64.exe -Config .\coletor.conf
param(
  [Parameter(Mandatory = $true)][string]$Binario,
  [Parameter(Mandatory = $true)][string]$Config
)
$ErrorActionPreference = "Stop"
$casa = "$env:ProgramData\vigia-coletor"
New-Item -ItemType Directory -Force -Path $casa | Out-Null
Copy-Item $Binario "$casa\vigia-coletor.exe" -Force
Copy-Item $Config "$casa\coletor.conf" -Force
# Só administradores e o sistema leem a configuração: ela tem as chaves.
icacls "$casa\coletor.conf" /inheritance:r /grant:r "Administrators:F" "SYSTEM:F" | Out-Null
& "$casa\vigia-coletor.exe" --config "$casa\coletor.conf" --check
if ($LASTEXITCODE -ne 0) { throw "a configuração não passou na conferência" }
if (Get-Service vigia-coletor -ErrorAction SilentlyContinue) {
  Stop-Service vigia-coletor -ErrorAction SilentlyContinue
  sc.exe delete vigia-coletor | Out-Null
  Start-Sleep -Seconds 2
}
New-Service -Name vigia-coletor -DisplayName "vigia-coletor" -StartupType Automatic `
  -Description "Recebe syslog, traps SNMP, e-mail e linhas de log e os envia ao vigia" `
  -BinaryPathName "`"$casa\vigia-coletor.exe`" --service --config `"$casa\coletor.conf`"" | Out-Null
# Se cair, o Windows o levanta de novo.
sc.exe failure vigia-coletor reset= 86400 actions= restart/5000/restart/5000/restart/60000 | Out-Null
Start-Service vigia-coletor
Get-Service vigia-coletor
