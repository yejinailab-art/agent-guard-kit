# agent-guard-kit

Claude Code에 붙여 쓰는 작은 안전 도구 모음입니다. 위험한 셸 명령을 실행 전에 멈추고, 로그 속 비밀 값을 가리고, 작업이 끝나면 소리로 알리고, 상태 줄에 지금 상황을 보여 줍니다. Node 20 이상만 있으면 되고 런타임 의존성은 없습니다.

> **먼저 알아 두세요.** 이 가드는 명령 글자를 해석해 판단하는 도구이지 샌드박스가 아닙니다. 실수를 줄여 줄 뿐, 일부러 피해 가려는 명령을 막는다고 보장하지 못합니다. 중요한 데이터는 백업하고, 격리가 필요하면 컨테이너나 Claude Code의 샌드박스와 권한 규칙을 함께 쓰세요.

## 30초 시작

```sh
git clone https://github.com/yejinailab-art/agent-guard-kit.git
cd agent-guard-kit

node bin/agent-guard.mjs check 'rm -rf /'      # 실행하지 않고 판정만 봅니다
node bin/agent-guard.mjs install               # settings.json에서 바뀔 부분만 보여 줍니다
node bin/agent-guard.mjs install --write       # 백업을 만들고 저장합니다
```

`agent-guard`라는 이름으로 쓰려면 이 폴더에서 `npm link`를 실행하세요. 설치하면 이 폴더의 경로가 설정에 들어가므로, 폴더를 옮겼다면 `install --write`를 다시 실행해야 합니다. 되돌릴 때는 `install --uninstall --write`입니다.

## 기능

### 1. guard: 실행 전 명령 검사

`PreToolUse` 훅으로 Bash, PowerShell, Monitor, Read, Grep 호출을 봅니다. 따옴표, `&&`, `;`, 파이프, 서브셸, `$(...)`, here-doc, 환경 변수 접두사, `sudo`, `bash -c`, `xargs`, `find -exec`, 함수와 반복문, 경로에 들어간 변수를 풀어서 봅니다.

| 결과 | 예 |
| --- | --- |
| 차단(`deny`) | `rm -rf /`, `X=/; rm -rf "$X"`, `rm -rf ~`, `git push --force origin main`, `dd of=/dev/sda`, 포크 폭탄, `chmod -R 777 /` |
| 확인(`ask`) | `rm -rf .`, 값을 모르는 변수의 삭제, `git reset --hard`, `git clean -fd`, `DROP`/`TRUNCATE`, `WHERE` 없는 `DELETE`, `curl … \| sh`, `chmod -R 777 폴더`, `cat .env`, `terraform destroy` |
| 의견 없음 | `echo "rm -rf /"`, `rm -rf node_modules`, 기능 브랜치의 `git push --force-with-lease`, `cat .env.example`, `source .env` |

의견이 없으면 아무것도 출력하지 않습니다. 그러면 Claude Code의 원래 권한 절차가 그대로 진행됩니다. 이 훅은 `allow`를 내지 않으므로 기존 권한을 느슨하게 만들지 않습니다.

### 2. redact: 비밀 값과 개인정보 가리기

```sh
agent-guard redact < deploy.log
tail -f app.log | agent-guard redact
```

API 키와 토큰, 개인 키 블록, 비밀번호, 이메일, 전화번호, 홈 폴더 경로를 가립니다. 형태가 알려지지 않은 토큰은 엔트로피로 찾고, 커밋 해시, UUID, `sha512-` 체크섬, 파일 경로는 남깁니다. 같은 값에는 같은 번호(`[REDACTED:email#1]`)가 붙어 로그의 흐름을 따라갈 수 있습니다. `--summary`는 가린 개수를 stderr에 적습니다.

### 3. chime: 알림음

완료(`done`), 내 차례(`needs`), 오류(`error`) 소리를 코드로 합성해 WAV로 만듭니다. 녹음이나 음성 샘플은 쓰지 않습니다. 재생기(`afplay`, `pw-play`, `paplay`, `aplay`, `ffplay`, Windows는 PowerShell)를 찾지 못하거나 재생이 바로 실패하면 터미널 벨을 씁니다. 조용한 시간에는 울리지 않습니다.

### 4. statusline: 상태 줄

```
컨텍스트 ━━━━━━━━━━ 42% 84k │ $1.23 │ ⎇ feature/cart │ 가드 8건 · 차단 3 · 확인 1
```

값이 없는 항목은 빼고, 터미널이 좁으면 덜 중요한 항목부터 숨깁니다. 비용은 Claude Code가 넘겨준 추정치로, 실제 청구액과 다를 수 있습니다. 퍼센트도 Claude Code가 계산한 값이며, v2.1.336부터는 자동 압축 기준 창에 대한 비율입니다.

### 5. install: 설정에 안전하게 추가

- 기본은 미리 보기이고 `--write`를 붙여야 저장합니다.
- 기존 훅 뒤에 우리 항목만 더하고, 제거할 때도 우리 항목만 뺍니다.
- 저장 전에 `settings.json.agent-guard-<시각>.bak`을 만듭니다.
- JSON을 읽지 못하면 아무것도 바꾸지 않습니다.
- 이미 쓰는 `statusLine`은 그대로 둡니다. 바꾸려면 `--replace-statusline`을 쓰고, 제거하면 원래 것이 돌아옵니다.
- `--scope user|project|local`, `--settings <파일>`, `--parts guard,chime,statusline`, `--node <경로>`를 쓸 수 있습니다.

### 6. report: 기록 요약

`agent-guard report --days 7`은 검사 수, 많이 걸린 규칙, 최근에 멈춘 명령을 보여 줍니다. 기록은 `~/.config/agent-guard/log.jsonl`에만 남고 어디에도 보내지 않습니다. 멈춘 명령은 redact를 거쳐 200자까지 저장하고, 통과한 명령은 글자를 저장하지 않습니다.

## 내 규칙

`config.example.json`을 `~/.config/agent-guard/config.json`으로 복사해 고칩니다.

```json
{
  "protectedBranches": ["main", "release/*"],
  "builtin": { "git-clean": "deny", "power": "off" },
  "rules": [
    { "id": "no-prod", "program": "kubectl", "args": ["*prod*"], "action": "deny", "reason": "운영은 직접" }
  ],
  "chime": { "quietHours": { "from": "22:30", "to": "08:00" } }
}
```

- `rules`는 풀어낸 명령 하나하나에 적용됩니다. `program`과 `args`는 `*`, `?`를 쓰는 글롭, `regex`는 정규식입니다.
- `allow`는 내장 규칙의 확인만 없앱니다. 차단을 풀려면 `builtin`에서 그 규칙을 `off`나 `ask`로 바꿔야 합니다.
- 규칙 이름은 `check` 결과에 나옵니다. 메시지를 영어로 보려면 `"lang": "en"`을 넣으세요.

## 문제가 생겼을 때의 동작

| 상황 | 동작 |
| --- | --- |
| 훅 입력이 비었거나 깨졌거나 5초 안에 끝나지 않음 | 확인을 요청합니다. `"onBadInput": "deny"`로 차단할 수 있습니다 |
| 셸 문법을 끝까지 해석하지 못함, 명령이 20만 자를 넘음 | 확인을 요청합니다 |
| `config.json`이 잘못됨 | 내장 규칙은 계속 적용하고, 고칠 때까지 검사 대상 호출마다 확인을 요청합니다. 사용자 차단 규칙이 조용히 사라지는 일을 막기 위해서입니다 |
| 가드 내부 오류 | 종료 코드 2로 명령을 막습니다 |
| 훅 자체가 시작되지 않거나 시간 초과 | 함께 넣는 `onFailure: "block"`이 막습니다. **Claude Code v2.1.295 이상**에서만 동작하며, 그보다 낮으면 명령이 통과할 수 있습니다 |
| 기록을 쓰지 못함 | 판정에는 영향이 없습니다 |
| 알림음이나 상태 줄의 입력이 깨짐 | 소리 없이, 또는 짧은 안내만 남기고 정상 종료합니다. `Stop` 훅이 종료 코드 2를 내면 Claude가 멈추지 못하기 때문입니다 |

## 작동 방식

1. `src/shell.mjs`가 명령을 구문 트리로 바꿉니다. 아무것도 실행하지 않습니다.
2. `src/analyze.mjs`가 변수, 현재 폴더, 함수를 추적하며 실행될 수 있는 단순 명령을 하나씩 꺼냅니다. 조건문은 모든 갈래를 봅니다.
3. `src/rules.mjs`, `git.mjs`, `sql.mjs`, `paths.mjs`가 명령의 대상과 범위를 보고 판정합니다.
4. `src/guard.mjs`가 공식 문서의 `hookSpecificOutput.permissionDecision` 형식으로 답합니다.

훅 형식은 공식 문서의 [Hooks reference](https://code.claude.com/docs/en/hooks)와 [Status line](https://code.claude.com/docs/en/statusline)을 2026-12-30에 확인해 맞췄습니다. 문서 기준으로 `args` 형식의 훅은 v2.1.139, 벨에 쓰는 `terminalSequence`는 v2.1.141부터 지원합니다.

## 테스트 결과

```
npm test
# tests 298
# pass 298
# fail 0
```

Linux의 Node 20, 22, 24에서 각각 실행한 결과입니다. 명령 표는 bash 199개(위험 121, 안전 78)와 PowerShell 12개이며, 모두 글자로만 해석하고 실행하지 않습니다. 설치 테스트는 임시 홈 폴더만 씁니다.

같은 컴퓨터의 Node 22에서 훅을 40번 실행한 시간은 p50 35~42ms, p95 38~78ms였고(네 차례 측정), 그중 node 시작만 p50 19~23ms였습니다. 판정 자체는 5,000번 평균 0.03~0.04ms였습니다. 컴퓨터마다 다릅니다.

## 한계

- 실행 중인 Claude Code 세션에 붙여 본 것이 아니라, 문서의 입력 형식을 훅에 넣어 시험했습니다.
- macOS와 Windows에서는 실행해 보지 않았습니다. PowerShell 해석은 bash보다 훨씬 좁습니다.
- 스크립트 파일의 내용은 읽지 않습니다. `bash deploy.sh`, `make clean`, `psql -f x.sql`, `npm run …` 안의 위험은 보이지 않습니다.
- 실행 중에 만들어지는 명령, 모르는 실행기를 거친 명령, 대부분의 Python/Node 코드 안 동작은 놓칩니다.
- `source .env` 뒤에 변수를 출력하는 경우나 프롬프트의 `@파일` 참조는 잡지 못합니다. 후자는 훅이 불리지 않습니다.
- `-p` 비대화형 실행에서는 답할 사람이 없어 확인 요청이 거절로 처리될 수 있습니다.
- redact는 줄 단위로 봅니다. 여러 줄로 나뉜 값, 짧거나 평범한 단어 같은 비밀은 놓칠 수 있으니 공유 전에 직접 확인하세요. 화면 자체를 가리지는 않고 글자만 바꿉니다.
- 오디오 장치가 없어도 재생기가 바로 실패하지 않으면 벨로 넘어가지 않습니다.

## Third-party

실행에 필요한 패키지는 없습니다. 아래는 시연 영상을 만드는 `tools/capture.mjs`에서만 씁니다(ffmpeg는 따로 필요합니다).

| 패키지 | 라이선스 |
| --- | --- |
| `@napi-rs/canvas` | MIT |
| `@fontsource/jetbrains-mono` | OFL-1.1 |
| `pretendard` | OFL-1.1 |

## License

MIT, Copyright (c) 2026 yejinailab. 이 프로젝트는 Anthropic과 관련이 없습니다.

---

## English

A small, dependency-free toolkit (Node 20+) that plugs into Claude Code through its documented hooks and status line.

- **guard**: a `PreToolUse` hook that parses shell commands and answers `deny`, `ask` or nothing. It never answers `allow`.
- **redact**: masks keys, tokens, private keys, passwords, e-mail addresses, phone numbers and home paths in text.
- **chime**: three synthesized sounds with quiet hours and a terminal bell fallback.
- **statusline**: context use, cost estimate, branch and guard counts.
- **install**: previews the `settings.json` change; `--write` saves it after a backup, `--uninstall --write` removes only our entries.
- **report**: summarises the local log. Nothing leaves your machine.

```sh
node bin/agent-guard.mjs check 'rm -rf /'
node bin/agent-guard.mjs install
node bin/agent-guard.mjs install --write
```

**This is a pattern guard, not a sandbox.** It reads the command text only, not script files, and it can be bypassed on purpose. Unreadable hook input, unparsable commands and a broken config lead to `ask`; an internal error blocks. If the hook cannot start at all, blocking relies on `onFailure: "block"`, which needs Claude Code v2.1.295 or later. It was tested on Linux with documented sample input, not inside a live Claude Code session. Set `"lang": "en"` in the config for English messages.
