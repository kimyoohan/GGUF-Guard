#!/bin/sh
# Start the whole-computer scan on the Mac where this file is opened.
base=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P) || exit 2
case "$(uname -m)" in
  arm64) binary="$base/bin/gguf-guard-macos-arm64" ;;
  x86_64) binary="$base/bin/gguf-guard-macos-x86_64" ;;
  *) binary="" ;;
esac
if [ -n "$binary" ] && [ -x "$binary" ]; then
  "$binary" --all-drives
elif command -v cargo >/dev/null 2>&1 && command -v rustc >/dev/null 2>&1 && rustc --version >/dev/null 2>&1; then
  if (cd "$base" && cargo build --locked --release --offline); then
    (cd "$base" && cargo run --quiet --locked --release --offline -- --all-drives)
  else
    printf '%s\n' "Rust 빌드를 완료하지 못해 해시 전용 검사를 사용합니다."
    /usr/bin/ruby --disable-gems "$base/launchers/Hash-Only-Mac.rb"
  fi
elif [ -x /usr/bin/ruby ]; then
  /usr/bin/ruby --disable-gems "$base/launchers/Hash-Only-Mac.rb"
else
  printf '%s\n' "이 Mac에서 Rust와 시스템 Ruby를 찾지 못했습니다. README.md의 소스 실행 방법을 확인하세요."
  exit 2
fi
code=$?
if [ -t 0 ]; then printf '\n%s' '종료하려면 Return 키를 누르세요. '; IFS= read -r key; fi
exit "$code"
