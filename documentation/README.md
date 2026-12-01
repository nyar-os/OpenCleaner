# OpenCleaner 开发者手册

## Layout

```text
projects/
  open-cleaner.rs/
    crates/               # Rust (core + napi cdylib)
  open-cleaner.ts/
    packages/
      open-cleaner/       # TS meta package (library + CLI + locales)
        dist/             # publish root (JS + gui/)
          gui/            # staged from open-cleaner-ui dist/static
      open-cleaner-ui/    # @vmz/ui WebView application
      open-cleaner-win32-x64/   # platform package (.node)
      open-cleaner-darwin-arm64/
      open-cleaner-darwin-x64/
      open-cleaner-linux-x64/
      open-cleaner-linux-arm64/
    sites/
      homepage/           # product homepage (VMZ site)
```

## Build

```bash
pnpm install
pnpm --filter @wae/open-cleaner-ui run design:init
pnpm run build
pnpm run gui
```

## 下游安装

以 WAE 构建、需要常驻全局命令的应用，应按 [install-migration.md](install-migration.md) 安装到 npm 全局前缀，而不是复制到 `%LOCALAPPDATA%\<App>\app` 再用 `npm link` 暴露。

## Audit

Actor attribution for every capability call comes from `--actor-id`, `--actor-kind` and `--actor-source`, or from `WAE_ACTOR_ID` / `WAE_ACTOR_KIND` / `WAE_ACTOR_SOURCE`. Records use the shared `wae.audit/v0` JSONL schema, land under `WAE_AUDIT_DIR` (or the platform state directory), and rotate by size. The GUI reads the same history through its `audit` IPC message.

## Platform boundary

File and disk scanning is portable. Windows registry inspection is Windows-only and fails with a structured `Unsupported` error elsewhere. The GUI host comes from the `wae` facade and builds for Windows, macOS and Linux. Registry cleaning is not implemented in this build, so `capabilities().registryClean` is `false` everywhere. Cross-target staging uses `OPEN_CLEANER_TARGET=<rust-triple> pnpm run stage:native`.
