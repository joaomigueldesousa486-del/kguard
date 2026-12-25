#!/data/data/com.termux/files/usr/bin/bash
./scripts/kguard-learn.sh policies/demo.kg ls >/dev/null 2>&1
echo "--- TESTE 1: Comando Autorizado ---"
./kguard policies/demo.kg ls >/dev/null && echo "[PASS] Liberado pelo Kernel!"
echo "--- TESTE 2: Bloqueio de Exclusao de Arquivos (Anti-Ransomware) ---"
touch /tmp/alvo_teste.txt 2>/dev/null
./kguard policies/demo.kg rm /tmp/alvo_teste.txt 2>/dev/null && echo "[FAIL]" || echo "[BLOCKED] Exclusao bloqueada pelo Kernel!"
echo "--- TESTE 3: Bloqueio de Rede (Air-Gap) ---"
./kguard policies/demo.kg ping -c 1 8.8.8.8 2>/dev/null && echo "[FAIL]" || echo "[BLOCKED] Rede bloqueada pelo Kernel!"
