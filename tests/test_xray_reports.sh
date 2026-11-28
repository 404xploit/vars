#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT_DIR/vars.sh"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vars-xray-test.XXXXXX")"
trap 'rm -rf -- "$TEST_DIR"' EXIT

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

FAKE_BIN="$TEST_DIR/bin"
mkdir -p "$FAKE_BIN"
cat > "$FAKE_BIN/xray" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
target=""
html_output=""
while (($#)); do
    case "$1" in
        --url)
            [[ $# -ge 2 ]] || exit 64
            target="$2"
            shift 2
            ;;
        --html-output)
            [[ $# -ge 2 ]] || exit 64
            html_output="$2"
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done
[[ -n "$target" && -n "$html_output" ]] || exit 64
mkdir -p -- "$(dirname -- "$html_output")"
printf '<html><body>%s</body></html>\n' "$target" > "$html_output"
printf 'scanned %s\n' "$target"
EOF
chmod +x "$FAKE_BIN/xray"

TARGETS="$TEST_DIR/targets.txt"
printf '%s\n' \
    'https://a.example.test/' \
    'https://b.example.test/' > "$TARGETS"
OUTPUT="$TEST_DIR/results"

VARS_BIN_DIR="$FAKE_BIN" PATH=/usr/bin:/bin \
    bash "$SCRIPT" -f "$TARGETS" -m full --keep-going -o "$OUTPUT" \
    >"$TEST_DIR/run.log" 2>&1

REPORT_ROOT="$OUTPUT/misc/xray-reports"
REPORT_DIR="$(find "$REPORT_ROOT" -mindepth 1 -maxdepth 1 -type d -print -quit)"
[[ -n "$REPORT_DIR" ]] || fail "diretório de relatórios por execução não foi criado"
[[ "$(find "$REPORT_DIR" -maxdepth 1 -type f -name '*.html' | wc -l)" -eq 2 ]] \
    || fail "cada alvo deveria possuir seu próprio relatório HTML"

grep -F 'https://a.example.test/' "$REPORT_DIR/target-0001.html" >/dev/null \
    || fail "relatório do primeiro alvo foi sobrescrito"
grep -F 'https://b.example.test/' "$REPORT_DIR/target-0002.html" >/dev/null \
    || fail "relatório do segundo alvo não foi preservado"
grep -F 'https://b.example.test/' "$OUTPUT/misc/xray.html" >/dev/null \
    || fail "artefato legado xray.html não aponta para o último relatório"
grep -F 'scanned https://a.example.test/' "$OUTPUT/misc/xray.txt" >/dev/null \
    || fail "saída textual do primeiro alvo foi perdida"
grep -F 'scanned https://b.example.test/' "$OUTPUT/misc/xray.txt" >/dev/null \
    || fail "saída textual do segundo alvo foi perdida"

# Reused output must reject symlinked Xray destinations before any scanner runs.
SYMLINK_OUTPUT="$TEST_DIR/symlink-output"
SYMLINK_TARGET="$TEST_DIR/sentinel.txt"
mkdir -p "$SYMLINK_OUTPUT/misc"
printf 'preserve-me\n' > "$SYMLINK_TARGET"
ln -s "$SYMLINK_TARGET" "$SYMLINK_OUTPUT/misc/xray.html"
if VARS_OUTPUT_REUSE=1 VARS_BIN_DIR="$FAKE_BIN" PATH=/usr/bin:/bin \
    bash "$SCRIPT" -f "$TARGETS" -m full --keep-going -o "$SYMLINK_OUTPUT" \
    >"$TEST_DIR/symlink.log" 2>&1; then
    fail "xray.html simbólico deveria ser rejeitado"
fi
[[ "$(cat "$SYMLINK_TARGET")" == "preserve-me" ]] \
    || fail "destino externo foi alterado por meio do link simbólico"

REPORT_SYMLINK_OUTPUT="$TEST_DIR/report-symlink-output"
REPORT_SYMLINK_TARGET="$TEST_DIR/report-sentinel"
mkdir -p "$REPORT_SYMLINK_OUTPUT/misc"
printf 'preserve-me\n' > "$REPORT_SYMLINK_TARGET"
ln -s "$TEST_DIR" "$REPORT_SYMLINK_OUTPUT/misc/xray-reports"
if VARS_OUTPUT_REUSE=1 VARS_BIN_DIR="$FAKE_BIN" PATH=/usr/bin:/bin \
    bash "$SCRIPT" -f "$TARGETS" -m full --keep-going -o "$REPORT_SYMLINK_OUTPUT" \
    >"$TEST_DIR/report-symlink.log" 2>&1; then
    fail "diretório xray-reports simbólico deveria ser rejeitado"
fi
[[ "$(cat "$REPORT_SYMLINK_TARGET")" == "preserve-me" ]] \
    || fail "diretório externo foi alterado por meio do link simbólico"

printf 'OK: Xray per-target reports\n'
