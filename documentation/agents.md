# OpenCleaner Agent 参考

## CLI 命令

```bash
pnpm --filter @wae/open-cleaner exec node ./dist/cli.js scan --limit 5
pnpm --filter @wae/open-cleaner exec node ./dist/cli.js capabilities
pnpm --filter @wae/open-cleaner exec node ./dist/cli.js registry --limit 5
pnpm --filter @wae/open-cleaner exec node ./dist/cli.js audit --actor agent-1 --capability scan --limit 20
pnpm --filter @wae/open-cleaner exec node ./dist/cli.js audit --help
```

## Exit codes

- `0` — success
- `1` — runtime failure
- `2` — usage error
- `3` — capability unavailable

## Audit actor flags

`--actor-id`, `--actor-kind`, `--actor-source`

## Capability states

`capabilities()` returns structured states. Every call writes to `wae.audit/v0`.
