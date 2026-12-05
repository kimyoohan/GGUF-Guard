# GGUF Guard

컴퓨터에 저장된 GGUF 모델을 찾아 공개 악성 파일의 SHA-256과 대조하고 파일 구조를 검사하는 읽기 전용 도구입니다. 브라우저판과 명령줄판이 같은 Rust 검사 코드를 사용합니다. 검사기는 모델을 로드하거나 채팅 템플릿을 실행하지 않습니다. 검사에 인터넷 연결이나 관리자 권한이 필요하지 않습니다.

## 빠른 시작

- **브라우저**에서 검사하려면 GitHub Releases의 `GGUF-Guard.html`을 열고 검사할 모델 파일이나 폴더를 선택합니다.
- **Windows x64 명령줄**에서 검사하려면 `GGUF-Guard-v1.1.0-windows-x64.zip`을 풀고 PowerShell에서 `.\bin\gguf-guard-windows.exe -- "C:\models"`를 실행합니다. 경로는 자신의 모델 폴더나 파일로 바꿉니다.
- **소스에서 실행**하려면 프로젝트 폴더에서 `cargo run --release --locked --offline -- "my-models"`를 실행합니다. Windows, macOS, Linux에서 해당 환경의 Rust와 Cargo를 사용합니다.

## 컴퓨터 전체 검사

Windows 배포 ZIP 또는 소스 압축을 푼 뒤 `launchers` 폴더를 엽니다. 운영체제의 시작 파일을 실행하면 연결된 로컬 드라이브에서 모델을 검색합니다.

| 운영체제 | 시작 파일 |
| --- | --- |
| Windows | `Scan-My-PC.cmd`를 더블클릭 |
| macOS | `Scan-My-Mac.command`를 더블클릭 |
| Linux | 압축을 푼 디렉터리의 터미널에서 `sh ./launchers/Scan-My-Linux.sh` 실행 |

시작 화면에서 실제 검사 방식을 확인하세요. Windows x64 배포 ZIP의 실행 파일은 파일 구조와 해시를 함께 검사합니다. 소스에서 시작하면 설치된 Rust와 Cargo로 오프라인 빌드합니다. Rust 없이 사용하는 **해시 전용** 모드는 Windows PowerShell과 .NET 또는 macOS 시스템 Ruby를 이용해 GGUF 후보의 전체 SHA-256을 내장 목록 7개와 대조합니다. 해시 전용 모드에서는 변형된 모델의 구조 이상과 의심스러운 템플릿은 판단하지 않습니다. Linux에서 소스로 시작하려면 호환되는 Rust와 Cargo가 필요합니다.

**검사 범위**는 실행한 사용자에게 읽기 권한이 있는, 연결·마운트된 로컬 드라이브입니다. 내장 디스크와 인식 가능한 외장·이동식 드라이브의 일반 파일에서 `.gguf` 확장자 또는 GGUF 시작 서명을 찾습니다. 후보로 확인한 파일만 끝까지 읽어 해시를 계산합니다. 디스크에 파일이 많거나 모델이 크면 시간이 걸립니다. 네트워크 공유, 가상 파일시스템, 링크 대상, 클라우드 전용 파일, 압축 파일 속의 모델은 검사 범위 밖입니다. 연결되지 않은 볼륨과 읽지 못한 폴더에는 결과가 적용되지 않습니다.

끝에 **공개 악성 해시 일치** 건수와 읽기 오류를 확인하세요. 일치한 모델은 사용을 중단하고 경로와 해시를 기록하세요. 0건이라는 표시는 읽은 후보 중 이번 목록에 일치하는 파일이 없었다는 뜻입니다. 파일이 디스크에 있다는 사실만으로 그 파일이나 관련 명령이 실행됐는지는 알 수 없습니다.

명령줄판에서 검사 범위만 미리 보거나 전체 결과를 JSON으로 남길 수도 있습니다.

```sh
cargo run --release --locked --offline -- --all-drives --list-roots
cargo run --release --locked --offline -- --all-drives
cargo run --release --locked --offline -- --all-drives --json > gguf-volume-report.json
```

## 폴더나 파일만 검사하기

1. 압축을 풀고 `GGUF-Guard.html`을 데스크톱 브라우저에서 엽니다. HTML 파일을 따로 받았다면 그 파일만 열어도 됩니다.
2. **폴더 선택**으로 모델 저장 폴더를 고르거나 **파일 선택**으로 모델 파일을 지정합니다. 폴더 선택 시 표시되는 브라우저 확인 창은 선택 폴더의 파일을 이 로컬 페이지에서 읽도록 허용합니다. 이 페이지는 파일을 인터넷으로 전송하지 않습니다.
3. **구조만 빠르게 검사**를 꺼 둔 채 **검사 시작**을 누릅니다. 기본 모드에서는 모든 후보 파일을 끝까지 읽어 SHA-256을 계산하므로 모델 총용량과 저장장치에 따라 시간이 걸립니다.
4. 결과의 파일 이름을 눌러 판정 근거와 해시를 확인합니다. **JSON 저장**은 완료한 파일의 결과를 다운로드합니다. 진행 중에는 **검사 중단**을 누를 수 있습니다. 다시 시작하면 선택한 범위를 처음부터 읽습니다.

브라우저는 직접 선택한 범위를 검사합니다. 앱 설정에서 모델 경로를 바꾼 경우에는 그 폴더를 고릅니다. 이름에 확장자가 없는 Ollama·Hugging Face 캐시 파일은 시작 서명으로 찾습니다. 링크 중심의 캐시에서는 실제 파일이 있는 `blobs` 폴더나 그 상위 저장소를 고르세요. 폴더 선택의 범위는 브라우저가 파일 선택기에 제공한 항목을 따릅니다.

| 사용 중인 프로그램 | 먼저 확인할 위치 |
| --- | --- |
| Ollama · macOS | `~/.ollama/models` |
| Ollama · Windows | `%USERPROFILE%\.ollama\models` |
| Ollama · Linux 표준 설치 | `/usr/share/ollama/.ollama/models` |
| LM Studio | 홈 폴더의 `.lmstudio/models`, 혹은 앱 설정의 실제 모델 저장 위치 |
| Hugging Face Hub | 홈 폴더의 `.cache/huggingface/hub`, 혹은 `HF_HUB_CACHE`가 가리키는 경로 |
| 직접 만든 프로그램 또는 llama.cpp | 프로그램이 모델을 내려받거나 읽는 폴더, 필요한 경우 다운로드 폴더 |

Ollama에서 `OLLAMA_MODELS`를 설정했다면 그 경로를 사용하세요. macOS 폴더 대화상자에서 **⌘⇧G**로 경로를 입력할 수 있습니다. Windows에서는 폴더 선택기의 주소 표시줄을 사용할 수 있습니다.

## 결과 해석

| 결과 | 의미와 다음 확인 |
| --- | --- |
| 공개 악성 해시 일치 | 전체 파일의 SHA-256이 공개 보고서에 등재된 악성 GGUF 파일과 일치합니다. 그 모델의 사용을 중단하고 파일 경로와 해시를 보관하세요. 해당 파일이 실행된 적이 있는지, 단말기가 감염됐는지는 이 검사만으로 판단할 수 없습니다. |
| 사용자 차단 목록 일치 | 사용자가 추가한 SHA-256과 일치합니다. 해당 목록의 출처와 항목의 근거를 확인하세요. |
| 추가 확인 필요 | 템플릿에 다운로드·명령 실행 관련 문자열이 함께 있거나 파일 끝 또는 텐서 사이에 예상 밖의 데이터가 있습니다. 정상적인 예시 텍스트나 다른 생성 도구도 원인이 될 수 있습니다. 배포자가 제공한 동일 버전·양자화 파일의 SHA-256과 비교하세요. |
| 파일 형식 이상 | 헤더·텐서 범위 등에 형식 오류가 있습니다. 다운로드 중단이나 잘못 붙은 확장자도 가능한 원인입니다. |
| 판정 보류 / 일부 검사 | 읽기 오류, 미지원 형식 또는 검사 한도에 도달한 항목이 있습니다. 개별 결과를 펼쳐 확인하세요. 다른 상태와 함께 일부 검사로 표시될 수 있습니다. |
| 검사 항목 이상 없음 | 선택한 모드와 범위에서 경고가 없었습니다. 새 변종, 정상 구조를 갖춘 미등록 악성 파일, 모델 가중치에 학습된 동작 등은 여전히 판별할 수 없습니다. |
| 후보 0개 | 선택한 범위에서 이름·서명이 GGUF인 파일이 발견되지 않았습니다. 다른 저장소나 계정은 별도 범위입니다. |

기본 대조 목록에는 2026년 11월 27일 Malspark 보고서에서 공개한 Huihui 3개 버전, Inkling 3개 버전, timdedid 공통 모델 1개 등 **서로 다른 전체 GGUF 파일 해시 7개**가 들어 있습니다. 확인 기준일은 2026년 12월 5일입니다. 목록은 이 버전에 고정돼 있습니다. 압축 파일 내부, 다른 모델 포맷, 프로세스·레지스트리·시스템 감염 흔적은 검사 범위 밖입니다.

## 기본 저장 위치 자동 검색

Rust와 Cargo가 설치된 컴퓨터에서는 소스로 실행할 수 있습니다. 외부 크레이트는 필요하지 않습니다. `Cargo.toml`이 있는 폴더에서 실행하세요.

```sh
cargo run --release --locked --offline
```

명령줄판은 인수 없이 실행하면 기본 모델 저장소와 다운로드 폴더를 검색합니다. 지원하는 환경 변수에는 `OLLAMA_MODELS`, `HF_HUB_CACHE`, `HUGGINGFACE_HUB_CACHE`, `HF_HOME`, `LLAMA_CACHE`, `XDG_CACHE_HOME`가 있습니다. 사용자 정의 경로나 외장 디스크는 명시적으로 지정할 수 있습니다. 탐색 중 심볼릭 링크와 Windows 재분석 지점은 건너뛰고 개수를 기록합니다. 권한 오류나 탐색 한도에 도달하면 부분 검사로 표시합니다.

```sh
cargo run --release --locked --offline -- --list-roots
cargo run --release --locked --offline -- "my-models"
cargo run --release --locked --offline -- --defaults "additional-models"
cargo run --release --locked --offline -- --json "my-models" > gguf-report.json
cargo run --release --locked --offline -- --denylist "blocked-sha256.txt" "my-models"
```

추가 차단 목록은 한 줄에 64자리 SHA-256 하나 또는 GNU `sha256sum` 형식입니다. 빈 줄과 `#`으로 시작하는 설명 줄을 사용할 수 있습니다. 신뢰하는 공급자나 보안 담당자가 **차단 대상으로 지정한 값만** 넣으세요. 정상 배포자의 체크섬과 비교하려면 결과에 표시된 SHA-256과 직접 대조하세요. `--quick`은 전체 파일 해시 비교를 생략합니다. 종료 코드 0은 선택한 검사 완료, 1은 탐지나 검토 항목, 2는 오류나 불완전 검사를 뜻합니다. 1과 2가 동시에 적용되면 1을 반환하며 JSON의 `incomplete` 필드가 상태를 보존합니다.

## 범위와 검사 한도

브라우저판은 한 번에 선택기가 제공한 경로 최대 50,000개, 파일 결과 최대 10,000개를 처리합니다. Rust 구조 검사에 필요한 구간을 읽을 때에는 최대 64 MiB의 캐시와 32회의 읽기 단계를 사용합니다. 이 한도에 걸리면 이유를 표시하며 기본 모드는 전체 파일의 SHA-256 대조를 계속합니다. 네이티브 기본 경로·직접 지정 폴더 탐색은 최대 500,000개 항목과 모델 후보 10,000개, 깊이 64까지 확인합니다. 네이티브 전체 드라이브 모드는 이 두 가지 개수 제한을 해제하고 최대 깊이 128까지 탐색합니다. 도달할 수 없는 위치와 깊이 제한은 부분 검사로 집계하며, 탐색 오류의 경로 예시는 최대 32개를 표시합니다. 양쪽 모두 지원하는 형식은 GGUF v2 리틀엔디언과 v3입니다. 알 수 없는 버전과 텐서 형식은 미확인 범위로 남깁니다.

구조 검사는 선언된 파일 범위, 겹친 텐서, 이름 중복, 헤더 정렬, 예상 밖의 후행 데이터 등을 확인합니다. 템플릿 확인은 문자 그대로 표시된 일부 패턴 조합을 찾는 방식입니다. 전체 가중치의 의미나 모델이 출력할 명령을 예측하지 않습니다.

## 개발 및 검증

명령줄판의 시작점은 `src/main.rs`, 형식 검사는 `src/parser.rs`, 공개 해시 목록은 `src/indicators.tsv`입니다. 검사 결과 JSON은 파일명과 경로를 포함하므로 필요한 범위에서 공유하세요.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked --offline -- -D warnings
cargo test --locked --offline
cargo build --bin gguf-guard --release --locked --offline
```

브라우저 파일을 다시 만들려면 Rust의 `wasm32-unknown-unknown` 타깃과 Node.js가 필요합니다. 타깃이 설치돼 있으면 아래 재빌드는 오프라인에서 동작합니다. 완성된 HTML을 실행할 때는 개발 도구가 필요하지 않습니다.

```sh
cargo build --lib --release --target wasm32-unknown-unknown --locked --offline
node web/build.mjs
```

### 원본 패키지의 검증 기록

- Linux용 Rust 테스트에서 GGUF 검사, 마운트 종류·경로 처리, 확장자 없는 후보, 중첩 볼륨, 접근 실패와 부분 검사, JSON 출력 및 추가 해시 목록을 확인했습니다.
- Linux의 WebKitGTK 2.54.3에서 단일 파일과 폴더 선택, 확장자가 없는 GGUF 탐색, 해시 대조, 사용자 목록 일치, 빠른 검사, 중단, JSON 내보내기를 확인했습니다.
- 무해한 테스트 폴더의 후보 5개에 대해 브라우저와 CLI가 같은 파일별 판정 및 SHA-256을 반환했습니다. 악성 실물 샘플의 실행 없이 공개 해시 조회와 우선순위, 추가 목록의 실제 파일 일치를 분리해 검증했습니다.
- 전체 드라이브 검색은 임시 파일 트리에서 외부 경로에 저장한 모델과 건너뛴 마운트, 전체 해시 대조를 시험했습니다. Linux의 실제 마운트 목록 열거도 확인했습니다. Windows·macOS 실기기와 사용자의 디스크 전체 검사는 수행하지 않았습니다.

### v1.1.0 배포판 검증

- Rust 1.100.0으로 Windows x64 실행 파일과 WebAssembly를 빌드했습니다. Rust 테스트 22개, `cargo fmt` 검사, Clippy 검사를 통과했습니다.
- Windows ZIP에서 꺼낸 실행 파일과 Microsoft Edge에서 연 배포용 HTML로 같은 합성 GGUF 샘플을 검사했습니다. 두 실행판에서 같은 SHA-256을 확인했습니다.

## 형식 및 탐지 근거

- [GGUF 형식 규격](https://github.com/ggml-org/ggml/blob/master/docs/gguf.md)
- [llama.cpp의 양자화 형식 크기 표](https://github.com/ggml-org/llama.cpp/blob/master/gguf-py/gguf/constants.py)
- [Malspark 원 보고서의 7.2절](https://malspark.com/blog/malicious-gguf-models-hugging-face/)
- [공개 지표의 파일별 SHA-256 대조표](https://cybersecuritynews.com/malware-in-hugging-face-ai-models/amp/)
- [Ollama 모델 저장 위치](https://docs.ollama.com/faq)
- [LM Studio 모델 디렉터리 구조](https://lmstudio.ai/docs/app/advanced/import-model)
- [Hugging Face 로컬 캐시](https://huggingface.co/docs/hub/en/local-cache)
- [Windows 드라이브 종류](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew)
- [Linux 마운트 목록](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html)
- [macOS의 파일 접근 권한](https://support.apple.com/guide/security/controlling-app-access-to-files-secddd1d86a6/web)

## 라이선스

GGUF Guard의 소스, 문서 및 공식 배포 파일은 [MIT 라이선스](LICENSE)를 따릅니다. 저작권 및 라이선스 고지를 포함해 상업적 사용, 수정 및 재배포를 할 수 있습니다. Rust 표준 라이브러리의 원래 저작권 고지는 Windows ZIP과 브라우저 HTML에 포함돼 있습니다.
