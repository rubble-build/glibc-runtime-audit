// Regression checks for audit.bash argument handling and report-directory safety.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

assert.equal(process.platform, 'linux', 'this audit regression requires Linux');
const rubble = process.env.RUBBLE_EXECUTABLE;
assert.ok(rubble, 'run through rubble script or set RUBBLE_EXECUTABLE');

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temp = mkdtempSync(join(tmpdir(), 'glibc-runtime-audit-tests-'));

const run = (command, args, options = {}) => {
  const result = spawnSync(command, args, {
    cwd: options.cwd ?? temp,
    env: options.env ?? process.env,
    encoding: 'utf8',
  });
  assert.equal(result.error, undefined, String(result.error));
  return {
    status: result.status ?? 1,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
  };
};

try {
  const info = run(rubble, ['-q', 'info', '--format', 'json', '--tools']);
  assert.equal(info.status, 0, info.stderr);
  const tools = JSON.parse(info.stdout).tools;
  const bash = tools.bash;
  assert.ok(bash && bash.startsWith('/'), 'managed Bash must have an absolute path');
  for (const name of ['env', 'mkdir', 'realpath', 'sha256sum', 'uname']) {
    assert.ok(tools[name] && tools[name].startsWith('/'), `missing managed tool: ${name}`);
  }

  // Verify audit.bash syntax directly under managed Bash.
  const syntax = run(bash, ['--noprofile', '--norc', '-n', join(repo, 'audit.bash')], { env: { PATH: '' } });
  assert.equal(syntax.status, 0, syntax.stderr);

  // Build a minimal isolated harness that sources audit.bash and wires managed tools.
  const harness = join(temp, 'run-audit.bash');
  const toolLines = ['env', 'mkdir', 'realpath', 'sha256sum', 'uname']
    .map((name) => `glibc_runtime_tools[${name}]=${JSON.stringify(tools[name])}`)
    .join('\n');
  writeFileSync(
    harness,
    `#!${bash}
set -euo pipefail
source ${JSON.stringify(join(repo, 'audit.bash'))}
if [[ \${1:-} == --help && $# == 1 ]]; then
  glibc_runtime_audit_usage
  exit 0
fi
declare -A glibc_runtime_tools=()
${toolLines}
glibc_runtime_tool() { local tool=$1; shift; "\${glibc_runtime_tools[$tool]}" "$@"; }
glibc_runtime_audit ${JSON.stringify(repo)} "$@"
`,
    { mode: 0o755 },
  );

  const invoke = (args) => run(bash, ['--noprofile', '--norc', harness, ...args], { env: { PATH: '' } });

  // Usage and argument validation.
  const help = invoke(['--help']);
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /Usage: rubble script audit-glibc-runtime \[options\]/);

  const noArgs = invoke([]);
  assert.equal(noArgs.status, 2, noArgs.stdout + noArgs.stderr);
  assert.match(noArgs.stderr, /target must be an absolute output directory/);

  const missingCc = invoke(['--cc']);
  assert.equal(missingCc.status, 2, missingCc.stdout + missingCc.stderr);
  assert.match(missingCc.stderr, /missing value for --cc/);

  // Reject report writes into disposable input outputs before any compilation.
  const target = join(temp, 'runtime');
  const dependency = join(temp, 'dependency');
  for (const output of [target, dependency]) mkdirSync(output);
  // This fixture is never a real compiler or loader. Reaching compilation is an
  // intentional error, which also lets the sibling-path case detect false rejection.
  const compilerText = `#!${bash}\nbuiltin printf 'AUDIT_TEST_COMPILER_REACHED\\n' >&2\nexit 77\n`;
  const loader = join(target, 'loader');
  writeFileSync(loader, compilerText, { mode: 0o755 });
  writeFileSync(join(dependency, 'data'), 'unchanged\n');

  const baseArgs = [
    '--target', target,
    '--allow-output', target,
    '--allow-output', dependency,
    '--loader', loader,
    '--library-dir', target,
    '--cc', loader,
    '--patchelf', loader,
  ];
  const unchanged = () => {
    assert.deepEqual(readdirSync(target), ['loader']);
    assert.deepEqual(readdirSync(dependency), ['data']);
    assert.equal(readFileSync(loader, 'utf8'), compilerText);
    assert.equal(readFileSync(join(dependency, 'data'), 'utf8'), 'unchanged\n');
  };

  const alias = join(temp, 'runtime-alias');
  symlinkSync(target, alias, 'dir');
  for (const report of [
    join(target, 'report'),
    join(dependency, 'report'),
    `${temp}/missing/../runtime/report`,
    join(alias, 'report'),
  ]) {
    const result = invoke([...baseArgs, '--output-dir', report]);
    assert.equal(result.status, 2, result.stdout + result.stderr);
    assert.match(result.stderr, /output-dir must be outside allowed outputs/);
    assert.equal(existsSync(report), false);
    assert.equal(existsSync(join(temp, 'missing')), false);
    unchanged();
  }

  // A lexically missing path can normalize to an existing directory or ancestor.
  const existing = join(temp, 'existing report');
  mkdirSync(existing);
  const sentinel = join(existing, 'metadata.tsv');
  writeFileSync(sentinel, 'preserve existing report\n');
  const entriesBefore = readdirSync(temp);
  for (const report of [`${temp}/missing/../existing report`, `${temp}/missing/..`]) {
    const result = invoke([...baseArgs, '--output-dir', report]);
    assert.equal(result.status, 2, result.stdout + result.stderr);
    assert.match(result.stderr, /output-dir must be a new absolute directory/);
    assert.deepEqual(readdirSync(temp), entriesBefore);
    assert.deepEqual(readdirSync(existing), ['metadata.tsv']);
    assert.equal(readFileSync(sentinel, 'utf8'), 'preserve existing report\n');
    unchanged();
  }

  // A sibling sharing the output's name prefix is outside the input boundary.
  // Also confirms running directly against a checkout with tests/ and LICENSE
  // hashes only the six declared audit files into metadata.tsv.
  const sibling = target + '-reports';
  const result = invoke([...baseArgs, '--output-dir', sibling]);
  assert.equal(result.status, 2, result.stdout + result.stderr);
  assert.match(readFileSync(join(sibling, 'preparation.log'), 'utf8'), /AUDIT_TEST_COMPILER_REACHED/);
  const metadata = readFileSync(join(sibling, 'metadata.tsv'), 'utf8');
  for (const file of ['probe.c', 'external-nss.c', 'external-gconv.c', 'passwd-namespace.c', 'audit.bash', 'README.md']) {
    assert.match(metadata, new RegExp(`sha256\\t[0-9a-f]{64}  .*\\/${file.replace('.', '\\.')}\\n`));
  }
  assert.doesNotMatch(metadata, /initialize\.c|build-initializer\.bash|LICENSE/);
  unchanged();

  console.log('PASS: glibc-runtime-audit syntax, argument validation, report-path safety, and metadata hashing');
} finally {
  rmSync(temp, { recursive: true, force: true });
}
