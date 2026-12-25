#!/data/data/com.termux/files/usr/bin/bash
OUT="$1"; shift; LOG="/tmp/kg_$$.log"
strace -f -e trace=openat,socket -o "$LOG" "$@"
echo "# KGuard Policy" > "$OUT"
grep -q "socket(AF_INET" "$LOG" && echo "NET:ALLOW" >> "$OUT" || echo "# NET:AIR-GAP" >> "$OUT"
grep -v "= -1" "$LOG" | grep "openat(" | grep -E "O_WRONLY|O_RDWR|O_CREAT" | grep -o '"/[^"]*"' | tr -d '"' | sort -u | sed 's/^/RW:/' >> "$OUT"
grep -v "= -1" "$LOG" | grep "openat(" | grep -vE "O_WRONLY|O_RDWR|O_CREAT" | grep -o '"/[^"]*"' | tr -d '"' | sort -u | sed 's/^/R:/' >> "$OUT"
sha256sum "$OUT" > "${OUT}.sha256"; rm -f "$LOG"
echo "[KGuard] Politica pronta: $OUT"
