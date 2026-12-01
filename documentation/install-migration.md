# 下游应用安装迁移指南（npm 全局）

面向以 WAE 构建、需要在本机常驻命令的下游应用（如 OpenVPN）。目标是把「自包含目录 + `npm link`」改成标准 npm 全局安装，使 `open-cleaner dev` 不需要任何安装目录特判。

## 为什么必须迁移

`dev` 只按 manifest 锚点识别项目：一个目录里有 `package.json`，它下面的 `node_modules`、`dist` 就是 level-1 产物。安装目录如果长这样，从规则角度和源码仓没有区别。

旧布局正是如此：

```text
%LOCALAPPDATA%\<App>\app\           ← 构建产物整体铺在这里（package.json + node_modules + dist）
%APPDATA%\npm\node_modules\@wae\<app>  ← junction 指向上面的 app 目录
%APPDATA%\npm\<app>.cmd               ← 全局命令垫片
```

junction 目标在用户目录第 4 层，落在默认 `max_depth=5` 的扫描范围里，因此会被当作项目；删除它的 `node_modules`/`dist` 等于删掉已安装的命令。

新布局把安装放到 npm 全局前缀，不存在「看起来像源码仓的安装目录」：

```text
%APPDATA%\npm\node_modules\@wae\<app>\          ← 真实副本，不是链接
%APPDATA%\npm\node_modules\@wae\<platform-pkg>\ ← 平台包（.node）
%APPDATA%\npm\node_modules\@wae\commander\      ← 依赖被 npm 提升到前缀下
%APPDATA%\npm\<app>.cmd / .ps1 / <app>          ← 全局垫片
```

它位于用户目录第 6 层，默认 `max_depth=5` 不可达。依赖在全局前缀里，删除开发仓的 `node_modules`/`dist`/`target` 不影响已安装命令。

## 迁移步骤

以 `<app>` 代指应用包、`<platform>` 代指当前平台的平台包（如 `@wae/open-vpn-win32-x64`）。

### 1. 构建并打包

```powershell
pnpm install
pnpm run build                    # 或 build:napi + build:ts
$tmp = Join-Path $env:TEMP "pkg"
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory $tmp | Out-Null

pnpm --filter <app> pack --pack-destination $tmp
pnpm --filter <platform> pack --pack-destination $tmp
```

打包前确认：

- 应用的 `files` 包含运行时需要的全部内容（`dist`、`locales`、README 等）；
- 平台包里确实有 `.node` 文件；
- tarball 里 `workspace:*` 已被 pnpm 改写为具体版本。

检查方式：

```powershell
tar -tzf "$tmp\<app-tarball>.tgz"
tar -xOf "$tmp\<app-tarball>.tgz" package/package.json | Select-String "workspace|dependencies"
```

### 2. 卸载旧的全局入口

```powershell
npm rm -g <app>
```

这一步会删掉全局前缀里的 junction 和垫片。旧的自包含目录（`%LOCALAPPDATA%\<App>\app`）此时先不要动。

### 3. 安装 tarball

```powershell
npm i -g "$tmp\<app-tarball>.tgz" "$tmp\<platform-tarball>.tgz"
```

两个包要在同一条命令里安装：主包把平台包声明为 `optionalDependencies`，同批安装可以避免 npm 去 registry 拉取同名包。

### 4. 验证

```powershell
npm ls -g --depth=0
Get-Command <app>                # 应指向 %APPDATA%\npm\<app>.ps1
<app> version
<app> doctor                     # 应用自己的自检命令
```

再确认包目录是真实目录、不是链接：

```powershell
(Get-Item "$env:APPDATA\npm\node_modules\@wae\<app>").LinkType   # 应为空
```

### 5. 删除旧目录

验证通过后再删除旧的自包含目录：

```powershell
Remove-Item "$env:LOCALAPPDATA\<App>" -Recurse -Force
```

如果旧目录里还有用户数据（配置、日志），先迁走再删；只应该删除构建产物。

### 6. 修改安装器 / 自更新 / CI

任何「把构建产物复制到 `%LOCALAPPDATA%\<App>\app` 再 `npm link`」的脚本都要替换为上面的 pack + `npm i -g` 流程。版本变化时：

```powershell
npm rm -g <app>
npm i -g <新 tarball> <平台 tarball>
```

同版本重装时 npm 可能判定为无变化，先 `npm rm -g` 或加 `--force`。

## 不要这样做

- **不要在全局前缀里 `npm link` 构建目录。** 链接不复制依赖，删除构建目录的 `node_modules`/`dist` 会让全局命令失效，同时把安装目录暴露在浅层路径上。
- **不要把 `node_modules` 直接铺在 `%LOCALAPPDATA%\<App>\app`。** 这和源码仓无法区分。
- **不要用 `dev --root` 扫描整个用户目录再调大 `--max-depth`。** 默认深度不会触及 npm 全局前缀；调大后可能把 `@wae\<app>\dist` 当产物。扫描根应指向工程目录。

## 回滚

```powershell
npm rm -g <app>
# 重新按旧流程安装，或直接把之前备份的 %LOCALAPPDATA%\<App>\app 恢复并用 npm link 暴露
```

旧流程只应作为临时回滚，不要长期使用。
