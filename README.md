# envstash

Zero-dependency Node 24 ESM encrypted local `.env` and `.dev.vars` profile vault for ephemeral git worktrees.

## Security Model

- **Key Derivation**: `node:crypto` `scryptSync` (`N=16384, r=8, p=1`) with a fresh 32-byte random salt on every save.
- **Authenticated Encryption**: `AES-256-GCM` with a fresh 12-byte random IV, 16-byte authentication tag, and profile-bound AAD (`envstash:v1:<profile>`).
- **Zero Plaintext Metadata**: Vault JSON files record only key count, source filename, and timestamps; secret values are never stored or printed in metadata.
- **Worktree Preflight**: `apply` and `strip` require an actual Git worktree and a contained, ignored target. They refuse tracked files, symlinks, junctions, and hard-linked files. `apply` checks the target before decrypting the profile and creates new files only. The old `--force-unignored` option no longer bypasses checks.
- **Managed Cleanup**: `apply` records an ownership receipt in the vault derived from the target path and file metadata, not its contents. `strip` needs the same vault, but no key. It overwrites only unchanged files created by `apply`, then unlinks them. Older files with no receipt, edited files, and unrelated env files must be reviewed and handled manually. This is not a guarantee of physical erasure on SSDs, copy-on-write filesystems, or backups.

## Usage

```bash
# Save an encrypted profile (using ENVSTASH_KEY or --key-file)
envstash save api-dev --from ./.env --key-file ~/.envstash.key

# List saved profiles, key counts, and timestamps
envstash ls [--json]

# Apply profile into a git-ignored worktree file
envstash apply api-dev --repo-dir ../worktree-feat --to .env --key-file ~/.envstash.key

# Remove unchanged .env / .dev.vars created by apply in a finished worktree
envstash strip --repo-dir ../worktree-feat
```

On Windows PowerShell:

```powershell
npm.cmd test
$env:ENVSTASH_KEY = "strong-local-passphrase"
node .\bin\envstash.js ls
```

Default vault location on Windows: `D:\Codex\Projects\.cache\envstash` (override with `--vault-dir` or `ENVSTASH_VAULT`).

For a custom destination, use `apply --to` and `strip --file` with a path inside the worktree. If you used a custom vault, select it again on strip via `--vault-dir` or `ENVSTASH_VAULT`. Default strip checks both existing `.env` and `.dev.vars` before removing either; use `--file` to select only the one you applied. Run apply and strip in a worktree you control, without concurrent processes replacing its directories or changing its Git index.

## Exit Codes

- `0`: Success
- `1`: Invalid CLI arguments
- `2`: Unsafe, tracked, unignored, or unmanaged target, wrong passphrase (GCM auth failure), or vault error

## License

MIT
