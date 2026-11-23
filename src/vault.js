import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { EnvstashError, decryptBuffer, encryptBuffer, extractEnvKeys } from './crypto.js';
import { inspectTarget, ownershipReceipt, receiptDirectory, requireIgnored, sameFile, sameFileVersion, worktreeRoot } from './targets.js';

export const DEFAULT_VAULT_DIR =
  process.platform === 'win32'
    ? 'D:\\Codex\\Projects\\.cache\\envstash'
    : path.join(os.homedir(), '.cache', 'envstash');

const PROFILE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export function validateProfileName(profile) {
  if (typeof profile !== 'string' || !PROFILE_NAME_RE.test(profile) || profile.includes('..')) {
    throw new EnvstashError(
      `Invalid profile name "${String(profile)}". Use alphanumeric characters, dots, underscores, or hyphens.`,
      'INVALID_PROFILE',
      2
    );
  }
  return profile;
}

export function resolveVaultDir(options = {}, env = process.env) {
  const raw = options.vaultDir || env.ENVSTASH_VAULT || DEFAULT_VAULT_DIR;
  return path.resolve(raw);
}

export function resolvePassphrase(options = {}, env = process.env) {
  if (options.keyFile) {
    const keyPath = path.resolve(options.keyFile);
    if (!fs.existsSync(keyPath) || !fs.statSync(keyPath).isFile()) {
      throw new EnvstashError(`Key file not found: ${keyPath}`, 'KEY_FILE_NOT_FOUND', 2);
    }
    const content = fs.readFileSync(keyPath, 'utf8').replace(/[\r\n]+$/, '');
    if (!content) {
      throw new EnvstashError(`Key file is empty: ${keyPath}`, 'EMPTY_KEY', 2);
    }
    return content;
  }

  if (typeof env.ENVSTASH_KEY === 'string' && env.ENVSTASH_KEY.length > 0) {
    return env.ENVSTASH_KEY;
  }

  throw new EnvstashError(
    'Missing passphrase: set ENVSTASH_KEY or pass --key-file <path>',
    'MISSING_KEY',
    2
  );
}

function getProfileFilePath(vaultDir, profile) {
  validateProfileName(profile);
  return path.join(vaultDir, `${profile}.json`);
}

export function saveProfile({ profile, fromFile, vaultDir, passphrase }) {
  validateProfileName(profile);
  const absFrom = path.resolve(fromFile);
  if (!fs.existsSync(absFrom) || !fs.statSync(absFrom).isFile()) {
    throw new EnvstashError(`Source env file does not exist: ${absFrom}`, 'SOURCE_NOT_FOUND', 2);
  }

  const plaintextBuf = fs.readFileSync(absFrom);
  const keys = extractEnvKeys(plaintextBuf);
  const encrypted = encryptBuffer(plaintextBuf, passphrase, profile);
  plaintextBuf.fill(0);

  fs.mkdirSync(vaultDir, { recursive: true, mode: 0o700 });
  const vaultFile = getProfileFilePath(vaultDir, profile);

  const now = new Date().toISOString();
  let createdAt = now;
  if (fs.existsSync(vaultFile)) {
    try {
      const prev = JSON.parse(fs.readFileSync(vaultFile, 'utf8'));
      if (typeof prev.createdAt === 'string') createdAt = prev.createdAt;
    } catch {
      // Overwrite corrupted metadata timestamp with current timestamp
    }
  }

  const record = {
    version: 1,
    profile,
    sourceFileName: path.basename(absFrom),
    keyCount: keys.length,
    createdAt,
    updatedAt: now,
    ...encrypted,
  };

  fs.writeFileSync(vaultFile, `${JSON.stringify(record, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });

  return {
    ok: true,
    profile,
    keyCount: keys.length,
    sourceFileName: record.sourceFileName,
    vaultFile,
    createdAt,
    updatedAt: now,
  };
}

export function listProfiles({ vaultDir }) {
  if (!fs.existsSync(vaultDir)) {
    return { ok: true, vaultDir, profiles: [] };
  }

  const entries = fs.readdirSync(vaultDir, { withFileTypes: true });
  const profiles = [];

  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith('.json')) continue;
    const full = path.join(vaultDir, entry.name);
    try {
      const raw = JSON.parse(fs.readFileSync(full, 'utf8'));
      profiles.push({
        profile: raw.profile ?? entry.name.slice(0, -5),
        keyCount: Number.isInteger(raw.keyCount) ? raw.keyCount : 0,
        sourceFileName: raw.sourceFileName ?? '.env',
        createdAt: raw.createdAt ?? null,
        updatedAt: raw.updatedAt ?? null,
      });
    } catch {
      // Ignore unreadable non-profile files
    }
  }

  profiles.sort((a, b) => a.profile.localeCompare(b.profile));
  return { ok: true, vaultDir, profiles };
}

export function applyProfile({
  profile,
  toFile,
  repoDir,
  vaultDir,
  passphrase,
}) {
  validateProfileName(profile);
  const vaultFile = getProfileFilePath(vaultDir, profile);
  if (!fs.existsSync(vaultFile) || !fs.statSync(vaultFile).isFile()) {
    throw new EnvstashError(`Saved profile "${profile}" not found in vault`, 'PROFILE_NOT_FOUND', 2);
  }

  let record;
  try {
    record = JSON.parse(fs.readFileSync(vaultFile, 'utf8'));
  } catch {
    throw new EnvstashError(`Vault profile "${profile}" contains invalid JSON`, 'CORRUPT_VAULT', 2);
  }

  const absRepo = worktreeRoot(repoDir);
  const defaultTargetName =
    record.sourceFileName === '.dev.vars' || record.sourceFileName === '.env'
      ? record.sourceFileName
      : '.env';
  const target = inspectTarget(absRepo, toFile ?? defaultTargetName);
  requireIgnored(absRepo, target);
  if (target.stat) {
    throw new EnvstashError(
      `Refusing to overwrite existing file "${target.gitPath}".`,
      'TARGET_EXISTS',
      2
    );
  }

  receiptDirectory(vaultDir);
  const plaintextBuf = decryptBuffer(record, passphrase, profile);
  let created;
  try {
    inspectTarget(absRepo, target.file);
    fs.mkdirSync(path.dirname(target.file), { recursive: true });
    inspectTarget(absRepo, target.file);
    const fd = fs.openSync(target.file, 'wx', 0o600);
    try {
      created = fs.fstatSync(fd, { bigint: true });
      fs.writeFileSync(fd, plaintextBuf);
    } finally {
      fs.closeSync(fd);
    }
    const written = inspectTarget(absRepo, target.file).stat;
    if (!sameFile(created, written)) {
      throw new EnvstashError('Target changed while applying the profile.', 'UNSAFE_TARGET', 2);
    }
    fs.writeFileSync(ownershipReceipt(vaultDir, target.file, written), '', { flag: 'wx', mode: 0o600 });
  } catch (err) {
    // Roll back only the file created by this call, never a replacement.
    if (created && sameFile(created, inspectTarget(absRepo, target.file).stat)) fs.unlinkSync(target.file);
    throw err;
  } finally {
    plaintextBuf.fill(0);
  }

  return {
    ok: true,
    profile,
    targetFile: target.file,
    keyCount: record.keyCount ?? 0,
    ignored: true,
    forcedUnignored: false,
  };
}

function requireUnchanged(current, expected) {
  if (!sameFileVersion(current, expected)) {
    throw new EnvstashError('Target changed during strip; refusing to continue.', 'TARGET_UNMANAGED', 2);
  }
}

function secureWipeAndUnlink(root, { file, stat }) {
  requireUnchanged(inspectTarget(root, file).stat, stat);
  const fd = fs.openSync(file, fs.constants.O_RDWR | (fs.constants.O_NOFOLLOW ?? 0));
  try {
    requireUnchanged(fs.fstatSync(fd, { bigint: true }), stat);
    const size = Number(stat.size);
    if (size > 0) {
      const chunkSize = Math.min(size, 64 * 1024);
      let offset = 0;
      while (offset < size) {
        const len = Math.min(chunkSize, size - offset);
        const rnd = crypto.randomBytes(len);
        fs.writeSync(fd, rnd, 0, len, offset);
        offset += len;
      }
      fs.fsyncSync(fd);

      const zeroBuf = Buffer.alloc(chunkSize, 0);
      offset = 0;
      while (offset < size) {
        const len = Math.min(chunkSize, size - offset);
        fs.writeSync(fd, zeroBuf, 0, len, offset);
        offset += len;
      }
      fs.fsyncSync(fd);
    }
  } finally {
    fs.closeSync(fd);
  }
  if (!sameFile(inspectTarget(root, file).stat, stat)) {
    throw new EnvstashError('Target identity changed during strip.', 'UNSAFE_TARGET', 2);
  }
  fs.unlinkSync(file);
}

export function stripWorktreeSecrets({ file, repoDir, vaultDir = resolveVaultDir() }) {
  const absRepo = worktreeRoot(repoDir);
  const candidates = file == null ? ['.env', '.dev.vars'] : [file];
  const managed = [];
  for (const candidate of candidates) {
    const target = inspectTarget(absRepo, candidate);
    if (file != null || target.stat) requireIgnored(absRepo, target);
    if (!target.stat) continue;
    const receipt = ownershipReceipt(vaultDir, target.file, target.stat);
    const marker = fs.lstatSync(receipt, { throwIfNoEntry: false });
    if (!marker?.isFile() || marker.nlink !== 1 || marker.size !== 0) {
      throw new EnvstashError(
        `Refusing to strip "${target.gitPath}": it is not an unchanged file applied from this vault.`,
        'TARGET_UNMANAGED', 2
      );
    }
    managed.push({ ...target, receipt });
  }

  const removed = [];
  for (const target of managed) {
    secureWipeAndUnlink(absRepo, target);
    fs.unlinkSync(target.receipt);
    removed.push(target.file);
  }
  return {
    ok: true,
    repoDir: absRepo,
    removed,
  };
}
