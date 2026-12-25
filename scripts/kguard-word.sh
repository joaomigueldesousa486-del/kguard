#!/data/data/com.termux/files/usr/bin/bash
OUT="$1"; shift
TEXTO=$(echo "$*" | tr '[:upper:]' '[:lower:]')
echo "# KGuard Policy (Gerada por Palavras)" > "$OUT"
echo "SYS:LOCK" >> "$OUT"
[[ "$TEXTO" == *"liberar rede"* || "$TEXTO" == *"com internet"* ]] && echo "NET:ALLOW" >> "$OUT"
for palavra in $TEXTO; do
    if [[ "$palavra" == /* ]]; then
        if [[ "$TEXTO" == *"gravar"* || "$TEXTO" == *"escrever"* || "$TEXTO" == *"liberar pasta"* ]]; then
            echo "RW:$palavra" >> "$OUT"
        else
            echo "R:$palavra" >> "$OUT"
        fi
    fi
done
echo "[KGuard Word] Politica criada em $OUT:"
cat "$OUT"
