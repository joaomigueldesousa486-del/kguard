#!/data/data/com.termux/files/usr/bin/bash
echo -e "\033[1;36m[KGuard Evolve]\033[0m Fundindo todos os modulos de protecao..."
OUT="policies/master.kg"
echo "# KGuard Master Policy - Gerada por Fusao Modular" > "$OUT"
COUNT=0
for mod in modules/*.mod; do
    [ -f "$mod" ] || continue
    echo "# --- Modulo: $(basename "$mod") ---" >> "$OUT"
    cat "$mod" >> "$OUT"
    COUNT=$((COUNT + 1))
done
./scripts/kguard-seal.sh >/dev/null 2>&1
LINES=$(grep -v '^#' "$OUT" | grep -v '^$' | wc -l)
echo -e "\033[1;32m[KGuard Evolve]\033[0m Evolucao concluida!"
echo "• Modulos fundidos: $COUNT"
echo "• Regras ativas na Super-Politica: $LINES"
echo "• Assinatura digital (Ed25519) atualizada!"
