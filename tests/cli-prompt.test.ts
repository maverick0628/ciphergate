import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { execFile, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomBytes } from 'node:crypto';

const CLI = join(process.cwd(), 'dist', 'cli.js');

/**
 * Run the built CLI with optional piped stdin, against an isolated db/keyfile.
 *
 * GATEWAY_URL / GATEWAY_CONSUMER_KEY are stripped from the inherited
 * environment. Anyone actually operating a gateway has those exported in their
 * shell profile, which puts the CLI into remote mode and fails every local-mode
 * test here at `init`.
 */
function run(args: string[], env: Record<string, string>, stdin?: string): Promise<{ stdout: string; code: number }> {
  const inherited = { ...process.env };
  delete inherited.GATEWAY_URL;
  delete inherited.GATEWAY_CONSUMER_KEY;
  return new Promise((resolve) => {
    const child = execFile('node', [CLI, ...args], { env: { ...inherited, ...env } }, (err, stdout) => {
      resolve({ stdout, code: (err as { code?: number } | null)?.code ?? 0 });
    });
    if (stdin !== undefined) {
      child.stdin?.write(stdin);
      child.stdin?.end();
    }
  });
}

describe('secret set — non-TTY (piped) value still reads correctly', () => {
  let dir: string;
  let env: Record<string, string>;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'sg-prompt-'));
    const keyfilePath = join(dir, 'test.key');
    writeFileSync(keyfilePath, randomBytes(32).toString('base64'));
    env = { GATEWAY_DB_PATH: join(dir, 'test.db'), GATEWAY_KEYFILE: keyfilePath };
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('reads a piped secret value (no --value) and stores it verbatim', async () => {
    const init = await run(['init'], env);
    expect(init.code).toBe(0);

    // No --value: the value is read from stdin (non-TTY path).
    const set = await run(['secret', 'set', 'MY_SECRET'], env, 'piped-secret-123\n');
    expect(set.code).toBe(0);

    const get = await run(['secret', 'get', 'MY_SECRET'], env);
    expect(get.stdout.trim()).toBe('piped-secret-123');
  });

  const MULTILINE = 'first line\nsecond line\nthird line\nlast line';

  it('stores every line of a piped multi-line value', async () => {
    await run(['init'], env);
    const set = await run(['secret', 'set', 'MULTI'], env, `${MULTILINE}\n`);
    expect(set.code).toBe(0);
    expect(set.stdout).toContain('(4 lines)');
    expect(set.stdout).not.toContain('second line');
    expect((await run(['secret', 'get', 'MULTI'], env)).stdout).toBe(`${MULTILINE}\n`);
  });

  it('stores a file with --file, and refuses --file with --value', async () => {
    await run(['init'], env);
    const path = join(dir, 'value.txt');
    writeFileSync(path, `${MULTILINE}\n`);
    expect((await run(['secret', 'set', 'MULTI', '--file', path], env)).code).toBe(0);
    expect((await run(['secret', 'get', 'MULTI'], env)).stdout).toBe(`${MULTILINE}\n`);

    expect((await run(['secret', 'set', 'MULTI', '--file', path, '--value', 'x'], env)).code).not.toBe(0);
    writeFileSync(path, '\n');
    expect((await run(['secret', 'set', 'MULTI', '--file', path], env)).code).not.toBe(0);
    expect((await run(['secret', 'get', 'MULTI'], env)).stdout).toBe(`${MULTILINE}\n`);
  });

  it('refuses a binary file and leaves the stored value alone', async () => {
    await run(['init'], env);
    await run(['secret', 'set', 'MULTI', '--value', 'before'], env);
    const path = join(dir, 'binary.der');
    writeFileSync(path, Buffer.from([0x30, 0x82, 0xff, 0xfe, 0x00]));
    const set = await run(['secret', 'set', 'MULTI', '--file', path], env);
    expect(set.code).not.toBe(0);
    expect((await run(['secret', 'get', 'MULTI'], env)).stdout.trim()).toBe('before');
  });

  it('does not echo the piped value back to stdout', async () => {
    await run(['init'], env);
    const set = await run(['secret', 'set', 'TOKEN'], env, 'sup3r-s3cret\n');
    // The prompt label may appear, but the secret value must not be echoed.
    expect(set.stdout).not.toContain('sup3r-s3cret');
  });
});

const hasPython = spawnSync('python3', ['-c', 'import pty']).status === 0;

/**
 * Runs a command on a real terminal, which readline treats differently from a
 * pipe. Sends the input once the prompt is up, then prints all the output.
 */
const PTY_DRIVER = `
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[2], sys.argv[2:])
out, sent = b'', False
while True:
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    out += chunk
    if not sent and b'Secret value: ' in out:
        os.write(fd, sys.argv[1].encode())
        sent = True
sys.stdout.write(out.decode())
sys.stdout.flush()
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
`;

describe.skipIf(!hasPython)('secret set — at a real terminal', () => {
  let dir: string;
  let env: Record<string, string>;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), 'sg-pty-'));
    const keyfilePath = join(dir, 'test.key');
    writeFileSync(keyfilePath, randomBytes(32).toString('base64'));
    env = { GATEWAY_DB_PATH: join(dir, 'test.db'), GATEWAY_KEYFILE: keyfilePath };
    await run(['init'], env);
    await run(['secret', 'set', 'TYPED', '--value', 'before'], env);
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  function typeAtPrompt(input: string): { output: string; code: number | null } {
    const inherited = { ...process.env };
    delete inherited.GATEWAY_URL;
    delete inherited.GATEWAY_CONSUMER_KEY;
    const result = spawnSync('python3', ['-c', PTY_DRIVER, input, 'node', CLI, 'secret', 'set', 'TYPED'], {
      env: { ...inherited, ...env }, encoding: 'utf8', timeout: 15_000,
    });
    return { output: result.stdout, code: result.status };
  }

  it('stores a typed value without echoing it', async () => {
    const { output, code } = typeAtPrompt('typed-value\r');
    expect(code).toBe(0);
    expect(output).not.toContain('typed-value');
    expect((await run(['secret', 'get', 'TYPED'], env)).stdout).toBe('typed-value\n');
  });

  it.each([
    ['with a trailing newline', 'paste-one\rpaste-two\rpaste-three\r'],
    ['without a trailing newline', 'paste-one\rpaste-two\rpaste-three'],
  ])('refuses a 3-line paste %s and keeps the stored value', async (_name, paste) => {
    const { output, code } = typeAtPrompt(paste);
    expect(code).toBe(1);
    expect(output).toContain('refusing a 3-line paste');
    expect(output).not.toContain('paste-');
    expect((await run(['secret', 'get', 'TYPED'], env)).stdout).toBe('before\n');
  });
});

describe('secret set — an empty value is refused, not stored', () => {
  let dir: string;
  let env: Record<string, string>;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'sg-empty-'));
    const keyfilePath = join(dir, 'test.key');
    writeFileSync(keyfilePath, randomBytes(32).toString('base64'));
    env = { GATEWAY_DB_PATH: join(dir, 'test.db'), GATEWAY_KEYFILE: keyfilePath };
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  /**
   * Regression for 2026-07-27: `secret set NAME --consumers a,b` with no
   * --value was intended only to widen the consumer list. The prompt returned
   * '', which is not undefined, so updateSecret encrypted the empty string and
   * destroyed the secret. There is no rollback.
   */
  it('does not blank an existing secret when the prompt comes back empty', async () => {
    expect((await run(['init'], env)).code).toBe(0);
    expect((await run(['secret', 'set', 'MY_SECRET', '--value', 'original-value'], env)).code).toBe(0);

    const wipe = await run(['secret', 'set', 'MY_SECRET', '--consumers', 'a,b'], env, '');
    expect(wipe.code).not.toBe(0);

    const got = await run(['secret', 'get', 'MY_SECRET'], env);
    expect(got.stdout.trim()).toBe('original-value');
  });

  it('still refuses on a bare newline', async () => {
    expect((await run(['init'], env)).code).toBe(0);
    expect((await run(['secret', 'set', 'S', '--value', 'v'], env)).code).toBe(0);
    expect((await run(['secret', 'set', 'S'], env, '\n')).code).not.toBe(0);
    expect((await run(['secret', 'get', 'S'], env)).stdout.trim()).toBe('v');
  });

  it('allows an explicit --value "" for a deliberate blank', async () => {
    expect((await run(['init'], env)).code).toBe(0);
    expect((await run(['secret', 'set', 'S', '--value', 'v'], env)).code).toBe(0);
    expect((await run(['secret', 'set', 'S', '--value', ''], env)).code).toBe(0);
    expect((await run(['secret', 'get', 'S'], env)).stdout.trim()).toBe('');
  });
});

describe('secret grant — changes consumers without touching the value', () => {
  let dir: string;
  let env: Record<string, string>;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'sg-grant-'));
    const keyfilePath = join(dir, 'test.key');
    writeFileSync(keyfilePath, randomBytes(32).toString('base64'));
    env = { GATEWAY_DB_PATH: join(dir, 'test.db'), GATEWAY_KEYFILE: keyfilePath };
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('widens the consumer list and leaves the value intact', async () => {
    expect((await run(['init'], env)).code).toBe(0);
    expect(
      (await run(['secret', 'set', 'TOK', '--value', 'secret-value', '--consumers', 'one'], env)).code,
    ).toBe(0);

    const grant = await run(['secret', 'grant', 'TOK', '--consumers', 'one,two'], env);
    expect(grant.code).toBe(0);
    expect(grant.stdout).toContain('value untouched');

    expect((await run(['secret', 'get', 'TOK'], env)).stdout.trim()).toBe('secret-value');
    expect((await run(['secret', 'list'], env)).stdout).toContain('two');
  });

  it('refuses when neither list is given', async () => {
    expect((await run(['init'], env)).code).toBe(0);
    expect((await run(['secret', 'set', 'TOK', '--value', 'v'], env)).code).toBe(0);
    expect((await run(['secret', 'grant', 'TOK'], env)).code).not.toBe(0);
  });

  it('refuses on a secret that does not exist', async () => {
    expect((await run(['init'], env)).code).toBe(0);
    expect((await run(['secret', 'grant', 'NOPE', '--consumers', 'a'], env)).code).not.toBe(0);
  });
});
