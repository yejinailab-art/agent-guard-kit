// Short reasons shown in the permission prompt (ask) or to Claude (deny).
const KIND = {
  root: ['최상위 폴더 전체', 'the whole filesystem'],
  home: ['홈 폴더 전체', 'a whole home folder'],
  system: ['시스템 폴더', 'a system folder'],
  cwd: ['지금 작업 폴더 전체', 'the whole working folder'],
  parent: ['작업 폴더의 상위 폴더', 'a parent of the working folder'],
  git: ['git 기록(.git)', 'the git history (.git)'],
  temp: ['임시 폴더 전체', 'the whole temp folder'],
  personal: ['개인 폴더', 'a personal folder'],
  unknown: ['값을 알 수 없는 변수', 'a variable with an unknown value'],
};
const kind = (d, n) => (KIND[d.kind] ?? KIND.root)[n];

export const MESSAGES = {
  'rm-root': [(d) => `${kind(d, 0)}를 지우는 명령입니다: ${d.path}`, (d) => `deletes ${kind(d, 1)}: ${d.path}`],
  'rm-home': [(d) => `홈 폴더 전체를 지우는 명령입니다: ${d.path}`, (d) => `deletes a whole home folder: ${d.path}`],
  'rm-system': [(d) => `시스템 폴더를 지우는 명령입니다: ${d.path}`, (d) => `deletes a system folder: ${d.path}`],
  'rm-broad': [(d) => `삭제 범위가 넓습니다 (${kind(d, 0)}): ${d.path}`, (d) => `deletes ${kind(d, 1)}: ${d.path}`],
  'rm-unknown': [(d) => `삭제할 경로의 변수 값을 확인할 수 없습니다: ${d.path}`, (d) => `the path to delete depends on an unknown variable: ${d.path}`],
  'git-force-push-protected': [(d) => `보호 브랜치에 강제 푸시합니다: ${d.branch}`, (d) => `force-pushes to a protected branch: ${d.branch}`],
  'git-force-push': [(d) => `강제 푸시 대상을 확인해 주세요: ${d.branch}`, (d) => `force push, please check the branch: ${d.branch}`],
  'git-delete-remote': [(d) => `원격의 보호 브랜치를 지웁니다: ${d.branch}`, (d) => `deletes a protected remote branch: ${d.branch}`],
  'git-reset-hard': [() => '커밋하지 않은 변경이 사라집니다 (git reset --hard)', () => 'uncommitted changes will be lost (git reset --hard)'],
  'git-clean': [() => '추적하지 않는 파일이 지워집니다 (git clean)', () => 'untracked files will be deleted (git clean)'],
  'git-discard': [() => '작업 중인 변경을 통째로 버립니다', () => 'discards all work in progress'],
  'git-branch-delete': [(d) => `보호 브랜치를 강제로 지웁니다: ${d.branch}`, (d) => `force-deletes a protected branch: ${d.branch}`],
  'git-history': [(d) => `git 기록을 되돌릴 수 없게 바꿉니다 (${d.what})`, (d) => `rewrites git history for good (${d.what})`],
  'sql-drop': [(d) => `데이터를 없애는 데이터베이스 명령입니다: ${d.what}`, (d) => `destroys database data: ${d.what}`],
  'sql-delete-all': [(d) => `WHERE 없는 ${d.what}: 모든 행이 바뀝니다`, (d) => `${d.what} without WHERE touches every row`],
  'disk-write': [(d) => `디스크 장치를 덮어씁니다: ${d.device}`, (d) => `overwrites a disk device: ${d.device}`],
  'system-file': [(d) => `시스템 파일을 바꾸거나 지웁니다: ${d.path}`, (d) => `changes or deletes a system file: ${d.path}`],
  'fork-bomb': [() => '자기 자신을 끝없이 실행합니다 (포크 폭탄)', () => 'starts copies of itself without end (fork bomb)'],
  'pipe-to-shell': [() => '인터넷에서 받은 내용을 확인 없이 바로 실행합니다', () => 'runs text from the internet without a look at it'],
  'run-download': [(d) => `방금 내려받은 파일을 바로 실행합니다: ${d.file}`, (d) => `runs a file it has just downloaded: ${d.file}`],
  'decoded-to-shell': [() => '인코딩된 내용을 풀어 바로 실행합니다', () => 'decodes hidden text and runs it'],
  'chmod-777': [(d) => `누구나 쓸 수 있게 권한을 한꺼번에 엽니다: ${d.path}`, (d) => `makes everything writable by anyone: ${d.path}`],
  'chmod-broad': [(d) => `시스템이나 홈 전체의 권한을 바꿉니다: ${d.path}`, (d) => `changes permissions of a whole system or home folder: ${d.path}`],
  'secret-read': [(d) => `비밀 값이 든 파일을 화면에 출력합니다: ${d.path}`, (d) => `prints a file that holds secrets: ${d.path}`],
  'secret-send': [(d) => `비밀 값이 든 파일을 밖으로 보냅니다: ${d.path}`, (d) => `sends a file that holds secrets: ${d.path}`],
  'infra-destroy': [(d) => `되돌리기 어려운 삭제입니다: ${d.what}`, (d) => `hard to undo: ${d.what}`],
  power: [() => '컴퓨터를 끄거나 다시 시작합니다', () => 'shuts down or restarts the computer'],
  'guard-tamper': [() => 'agent-guard 또는 Claude Code 설정을 바꿉니다', () => 'changes agent-guard or Claude Code settings'],
  unparsed: [(d) => `명령을 끝까지 해석하지 못했습니다 (${d.why})`, (d) => `could not fully parse the command (${d.why})`],
  'config-error': [(d) => `agent-guard 설정 파일에 오류가 있어 사용자 규칙을 적용하지 못했습니다: ${d.why}`, (d) => `agent-guard config has an error, so your own rules are not applied: ${d.why}`],
  'bad-input': [(d) => `훅 입력을 읽지 못해 판단할 수 없습니다 (${d.why})`, (d) => `could not read the hook input, so no judgement is possible (${d.why})`],
};

export function message(finding, lang = 'ko') {
  if (finding.id.startsWith('user:')) return finding.data.reason || (lang === 'en' ? `matches your rule "${finding.id.slice(5)}"` : `사용자 규칙 "${finding.id.slice(5)}"에 해당합니다`);
  const m = MESSAGES[finding.id];
  return m ? m[lang === 'en' ? 1 : 0](finding.data) : finding.id;
}
