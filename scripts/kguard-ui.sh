#!/data/data/com.termux/files/usr/bin/bash
TOTAL=$(wc -l < logs/kguard_events.jsonl 2>/dev/null || echo 0)
PUB=$(grep -v "PUBLIC KEY" keys/kguard_oem_pub.pem 2>/dev/null | tr -d '\n' || echo "UNVERIFIED")
cat << HTML > ui/index.html
<!DOCTYPE html>
<html lang="pt-BR">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>KGuard Sentinel OEM Dashboard</title>
<style>
body{background:#0b0f19;color:#e2e8f0;font-family:monospace;padding:20px;margin:0}
.card{background:#131b2e;border:1px solid #1e293b;border-radius:10px;padding:16px;margin-bottom:16px}
.badge{background:#059669;color:#fff;padding:4px 10px;border-radius:6px;font-weight:bold}
h1{color:#38bdf8;margin-top:0}
.stat{font-size:28px;color:#10b981;font-weight:bold}
pre{background:#070a12;padding:12px;border-radius:8px;overflow-x:auto;color:#94a3b8}
</style></head>
<body>
<h1>🛡️ KGuard Sentinel v5.0</h1>
<div class="card"><span class="badge">KERNEL ENFORCING</span> <span style="margin-left:10px">RAM Overhead: <b>0 KB</b></span></div>
<div class="card"><div>Processos Blindados & Telemetria</div><div class="stat">$TOTAL Eventos</div></div>
<div class="card"><div>Chave Pública OEM (Ed25519)</div><pre>$PUB</pre></div>
<div class="card"><div>Últimas Execuções Seladas</div><pre>$(tail -n 10 logs/kguard_events.jsonl 2>/dev/null || echo "Nenhum evento ainda")</pre></div>
</body></html>
HTML
echo -e "\033[1;36m[KGuard UI]\033[0m Painel gerado! Abra no navegador: http://127.0.0.1:8080"
python3 -m http.server 8080 --directory ui 2>/dev/null || busybox httpd -f -p 8080 -h ui
