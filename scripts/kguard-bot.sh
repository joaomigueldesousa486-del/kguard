#!/data/data/com.termux/files/usr/bin/bash
COMANDOS=("ls" "date" "uname -a" "whoami" "df -h" "free -m" "ps" "id" "pwd")
echo "[KGuard Bot] Maquina autonoma iniciada. Gerando regras continuamente..."
while true; do
    for cmd in "${COMANDOS[@]}"; do
        NOME=$(echo "$cmd" | awk '{print $1}')
        ALVO="policies/auto/auto_${NOME}.kg"
        ./scripts/kguard-learn.sh "$ALVO" $cmd >/dev/null 2>&1
        [ -f scripts/kguard-seal.sh ] && ./scripts/kguard-seal.sh "$ALVO" >/dev/null 2>&1
        echo "[$(date +%H:%M:%S)] Regra atualizada: $ALVO ($(grep -v '^#' "$ALVO" | wc -l) linhas)"
        sleep 5
    done
done
