import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { EnvstashError } from './crypto.js';

const statOptions = { bigint: true, throwIfNoEntry: false };

function unsafe() {
  throw new EnvstashError('Target must be a regular, unlinked path inside the selected worktree.', 'UNSAFE_TARGET', 2);
}

function inspectPath(absolute) {
  const { root } = path.parse(absolute);
  let current = root;
  let stat = fs.lstatSync(root, statOptions);
  let parent = root;
  for (const part of absolute.slice(root.length).split(path.sep).filter(Boolean)) {
    if (!stat) break;
    if (!stat.isDirectory()) unsafe();
    parent = current;
    current = path.join(current, part);
    stat = fs.lstatSync(current, statOptions);
    if (stat && (stat.isSymbolicLink() || path.relative(current, fs.realpathSync.native(current)) !== '')) unsafe();
  }
  return { stat, parent };
}

function git(cwd, ...args) {
  // Git can inherit a different worktree or index from a caller such as a hook.
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^GIT_/i.test(name)));
  return spawnSync('git', ['--no-optional-locks', '-C', cwd, ...args], {
    encoding: 'utf8', env, windowsHide: true, timeout: 5000,
  });
}

function gitFailed() {
  throw new EnvstashError('Cannot verify Git worktree or ignore rules for the selected target.', 'GIT_PREFLIGHT_FAILED', 2);
}

function verifyGitRoot(dir, expectedRoot) {
  const root = git(dir, 'rev-parse', '--show-toplevel');
  if (root.status !== 0 || root.error || root.stderr || !root.stdout ||
    path.relative(expectedRoot, root.stdout.replace(/\r?\n$/, '')) !== '') {
    gitFailed();
  }
}

export function worktreeRoot(repoDir) {
  const root = path.resolve(repoDir || '.');
  if (!inspectPath(root).stat?.isDirectory()) {
    throw new EnvstashError(`Repository directory does not exist: ${root}`, 'REPO_NOT_FOUND', 2);
  }
  verifyGitRoot(root, root);
  return root;
}

export function inspectTarget(root, requested) {
  if (typeof requested !== 'string' || !requested || requested.includes('\0')) unsafe();
  const win = process.platform === 'win32';
  const { root: drive } = path.parse(requested);
  const parts = requested.slice(drive.length).split(win ? /[\\/]/ : /\//);
  if (parts.includes('..')) unsafe();
  if (win && ((drive && !/^[A-Z]:[\\/]$/i.test(drive)) || parts.some((part) => part !== '.' && (
    /[<>:"|?*\x00-\x1f]|[. ]$/.test(part) || /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(part)
  )))) unsafe();

  const file = path.resolve(root, requested);
  const relative = path.relative(root, file);
  const segments = relative.split(path.sep);
  if (!relative || path.isAbsolute(relative) || segments[0] === '..' || segments.some((part) => /^\.git$/i.test(part))) {
    unsafe();
  }
  const { stat, parent } = inspectPath(file);
  if (stat && (!stat.isFile() || stat.nlink !== 1n)) unsafe();
  return { file, gitPath: segments.join('/'), parent, stat };
}

export function requireIgnored(root, target) {
  if (target.parent !== root) verifyGitRoot(target.parent, root);
  const tracked = git(root, 'ls-files', '--cached', '-z', '--', `:(literal,icase)${target.gitPath}`);
  if (tracked.status !== 0 || tracked.error || tracked.stderr) gitFailed();
  if (tracked.stdout) {
    throw new EnvstashError(`Refusing to change tracked file "${target.gitPath}".`, 'TARGET_TRACKED', 2);
  }
  const ignored = git(root, 'check-ignore', '-q', '--', `./${target.gitPath}`);
  if (ignored.error || ignored.stderr) gitFailed();
  if (ignored.status === 1) {
    throw new EnvstashError(`Refusing to change "${target.gitPath}": it must be ignored by Git.`, 'TARGET_UNIGNORED', 2);
  }
  if (ignored.status !== 0) gitFailed();
}

export function sameFile(left, right) {
  return Boolean(left?.isFile() && right?.isFile() && left.nlink === 1n && right.nlink === 1n &&
    left.ino !== 0n && left.dev === right.dev && left.ino === right.ino && left.birthtimeNs === right.birthtimeNs);
}

export function sameFileVersion(left, right) {
  return sameFile(left, right) && left.size === right.size && left.ctimeNs === right.ctimeNs && left.mtimeNs === right.mtimeNs;
}

export function receiptDirectory(vaultDir) {
  const vault = path.resolve(vaultDir);
  if (!inspectPath(vault).stat?.isDirectory()) {
    throw new EnvstashError('Cannot find the vault used to apply this file.', 'TARGET_UNMANAGED', 2);
  }
  return vault;
}

export function ownershipReceipt(vaultDir, file, stat) {
  if (!stat?.isFile() || stat.nlink !== 1n || stat.ino === 0n) unsafe();
  const key = process.platform === 'win32' ? file.toLowerCase() : file;
  const identity = [key, stat.dev, stat.ino, stat.birthtimeNs, stat.ctimeNs, stat.mtimeNs, stat.size];
  const hash = createHash('sha256').update(identity.join('\0')).digest('hex');
  return path.join(receiptDirectory(vaultDir), `.envstash-applied-${hash}`);
}
