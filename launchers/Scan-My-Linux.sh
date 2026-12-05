#!/bin/sh
base=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P) || exit 2
if [ "$(uname -m)" = x86_64 ] && [ -f "$base/bin/gguf-guard-linux-x86_64" ]; then
  if [ ! -x "$base/bin/gguf-guard-linux-x86_64" ]; then
    printf '%s\n' "실행 권한이 필요합니다. 압축 해제 폴더에서 chmod +x ./bin/gguf-guard-linux-x86_64 를 실행하세요."
    exit 2
  fi
  "$base/bin/gguf-guard-linux-x86_64" --all-drives
elif command -v cargo >/dev/null 2>&1; then
  (cd "$base" && cargo run --release --offline --locked -- --all-drives)
else
  printf '%s\n' "이 Linux CPU에서는 Rust와 Cargo가 필요합니다. README.md를 확인하세요."
  exit 2
fi
code=$?
if [ -t 0 ]; then printf '\n%s' '종료하려면 Enter 키를 누르세요. '; IFS= read -r key; fi
exit "$code"
