# Despliega los workflows del laboratorio en el n8n local (contenedor n8n-phishing-lab).
#  1. Genera la versión PÚBLICA de cada workflow en workflows/ (sin IDs de credenciales ni datos personales).
#  2. Genera la versión DESPLEGADA con src/config.local.json (ignorado por Git) y la importa y publica.
# Uso:  powershell -File src/deploy.ps1
$src  = $PSScriptRoot
$repo = Split-Path $src -Parent
$cfg  = Join-Path $src "config.local.json"
$tmp  = Join-Path $env:TEMP "phishing-lab-deploy"
if (-not (Test-Path $cfg)) { Write-Error "Falta $cfg (copia src/config.example.json y complétalo)"; exit 1 }
New-Item -ItemType Directory -Force $tmp | Out-Null

# Versiones públicas (repo)
python -I "$src\build03.py" "$repo\workflows\03-analizador.json" | Out-Null
python -I "$src\build_extra.py" "$repo\workflows" | Out-Null
# Versiones desplegadas (con credenciales)
python -I "$src\build03.py" "$tmp\03.json" $cfg | Out-Null
python -I "$src\build_extra.py" $tmp $cfg | Out-Null

docker exec n8n-phishing-lab mkdir -p /tmp/wf
docker cp "$tmp\04-notificar-errores.json" n8n-phishing-lab:/tmp/wf/04.json
docker cp "$tmp\03.json" n8n-phishing-lab:/tmp/wf/03.json
foreach ($w in '04', '03') {
  docker exec n8n-phishing-lab n8n import:workflow --input=/tmp/wf/$w.json 2>&1 | Select-String "Success|rror|fail"
}
foreach ($id in 'PhLab04ErrorNt0', 'PhLab03Analyze0') {
  docker exec n8n-phishing-lab n8n publish:workflow --id=$id 2>&1 | Select-String -NotMatch "license SDK|Publishing workflow|A running n8n"
}
Remove-Item "$tmp\*" -Force   # las versiones con credenciales no se dejan en disco

# Esperar a que el webhook esté activo: un POST vacío debe dar 400 (validación), no 404.
for ($i = 0; $i -lt 30; $i++) {
  try { Invoke-RestMethod -Method Post -Uri http://localhost:5678/webhook/analyze -ContentType 'application/json' -Body '{}' | Out-Null }
  catch { if ($_.Exception.Response.StatusCode.value__ -eq 400) { "webhook activo"; break } }
  Start-Sleep 2
}
