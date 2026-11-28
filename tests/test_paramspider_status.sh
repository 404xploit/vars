#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT_DIR/vars.sh"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vars-paramspider-test.XXXXXX")"
trap 'rm -rf -- "$TEST_DIR"' EXIT

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

FAKE_BIN="$TEST_DIR/bin"
mkdir -p "$FAKE_BIN"
cat > "$FAKE_BIN/paramspider" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
domain=""
while (($#)); do
    case "$1" in
        -d)
            [[ $# -ge 2 ]] || exit 64
            domain="$2"
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done
printf '%s\n' "$domain" >> "$PARAMSPIDER_CALLS"
if [[ "$domain" == "a.example.test" ]]; then
    exit 17
fi
printf 'https://%s/params?id=1\n' "$domain"
EOF
chmod +x "$FAKE_BIN/paramspider"

TARGETS="$TEST_DIR/targets.txt"
printf '%s\n' \
    'https://a.example.test/' \
    'https://b.example.test/' > "$TARGETS"
OUTPUT="$TEST_DIR/results"
CALLS="$TEST_DIR/calls.txt"

if PARAMSPIDER_CALLS="$CALLS" VARS_BIN_DIR="$FAKE_BIN" PATH=/usr/bin:/bin \
    bash "$SCRIPT" -f "$TARGETS" -m recon -o "$OUTPUT" >"$TEST_DIR/run.log" 2>&1; then
    fail "falha do primeiro host deveria tornar a etapa ParamSpider malsucedida"
fi

[[ -f "$CALLS" ]] || fail "stub ParamSpider não foi executado"
grep -Fx 'a.example.test' "$CALLS" >/dev/null || fail "primeiro host não foi processado"
grep -Fx 'b.example.test' "$CALLS" >/dev/null || fail "falha interrompeu o processamento dos hosts seguintes"

grep -F $'ParamSpider (parâmetros)\tfailed\t17' "$OUTPUT/meta/execution-status.tsv" >/dev/null \
    || fail "status/código de retorno da falha não foi registrado"
grep -F $'recon\t' "$OUTPUT/meta/module-status.tsv" | grep -F $'\tfailed\t' >/dev/null \
    || fail "módulo recon deveria ser marcado como failed"
grep -F 'https://b.example.test/params?id=1' "$OUTPUT/misc/paramspider.txt" >/dev/null \
    || fail "saída do host bem-sucedido foi perdida"
grep -F 'exit_status=1' "$OUTPUT/meta/summary.txt" >/dev/null \
    || fail "resumo deveria preservar o status de falha"

printf 'OK: ParamSpider failure propagation\n'
