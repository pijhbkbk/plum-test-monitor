# Plum Test Monitor · 梅花试验监测器

用于 Apple Silicon 的原生 macOS 菜单栏应用。载入本地 JSON 计划，预览后启动。即使关闭菜单界面，独立的进程托管者仍能接收两路输出并回收目标。每次尝试都有自己的目录、启动记录和等待结果。第三次同点同类中断会生成待决请求，其他就绪项目继续。

## R4 窗口生命周期与回放

使用 `make OUT="$out" MODE=Release test-lifecycle` 在全新的绝对输出目录构建原生回放程序，验证双屏坐标、交接、退出、时限、GPU 采样语义与计分读者。输入均由测试生成。详见[运行方法、协议边界及撤回](docs/window-lifecycle.md)。

## M3.2.1 装配边界候选

每轮用新 OUT。Debug 和 Release 保留自制夹具及原有普通程序回归，禁止真实 Metal 执行。实际 Metal 专用构建用 `make OUT="$out" field`，产物在 Field，保留原现场确认和验签。此命令只构建监测器。参见[签名与回归边界](docs/pack-scope.md)。

## M3.1 修订

M3.1 使用 `r10-ptm-2` 和 `bundle_resources_v1`，从当场 C-export 的已提交结果组装一对签名应用。源模板、实启镜像、PCK 和时钟身份分别核验。上一代 Metal 原始计划仅供回查。详见[包内资源、身份与复验](docs/assembly.md)。

`make OUT="$out" test-m31` 在已构建的 Release 上验证装配、签名、挂起核身、故障恢复和双包复算。`regression` 已包含此目标。测试只能使用自制 ARM64 夹具，独立注入程序不能执行真实计划。

### M3 基础能力

新增 [Metal 真实协议和隔离演练](docs/metal.md)、[双路看护](docs/watch.md) 和 [逐帧计分与复算](docs/score.md)。完整验证走隔离程序。真实模板只供预览和以后获准后的本机绑定，所有默认入口都不会启动引擎。

配对代次与点内重试独立。整场、时间窗口、最近五分钟和单次导出共享截止投影。受阻、缺失、负面功能、未核实回收与已完成分别显示。旧版账本仅作只读导出，恢复时保留旧应用及原运行目录。

## 从源码运行

使用 macOS 26 或更新版本、Apple Clang 和 macOS SDK。v1.0 的开发验证平台为 ARM64、macOS 27.3.1、Apple Clang 21 和 SDK 27.3。构建、签名和应用运行仅使用系统组件。离线自动化和复算使用 Python 3.10 或更新版本的标准库。源码树外放置每批独立输出。

```sh
umask 077
out="$(mktemp -d "$PWD/../ptm.XXXXXXXX")"
make OUT="$out" release verify
open "$out/Release/Plum Test Monitor.app"
```

点菜单栏波形图标，选择 **试验计划 → 载入示例 → 启动新试验**。等到“完成 2 / 3，待决 1”，打开 **查看三次证据**，再从 **导出** 保存整场 ZIP。详见[菜单操作](docs/menu.md)和[安装、卸载及恢复](docs/operations.md)。

## 复验

在新克隆中执行以下命令。回归会显示自有菜单面板，运行短时原生夹具和故障注入，保留真实失败、原始帧输入及复算结果。每次使用新目录。请勿并发执行计时对照和插桩测试。

```sh
umask 077
out="$(mktemp -d "$PWD/../ptm-check.XXXXXXXX")"
make OUT="$out" regression
python3 -IB tools/verify_run.py "$out/checks-Release"
python3 -IB tools/m3_audit.py "$out/checks-Release"
make OUT="$out/instrumented" diagnostics
```

新增的 `make test-m3` 覆盖 24 槽中断、真实协议演练、负面对照、导出和离线复算，仅运行本应用及其自有夹具。另可单独运行 `make debug`、`make release`、`make verify`、`make test`、`make test-integration`、`make test-replay`、`make test-load`。始终传同一个绝对 `OUT` 路径。后三项依赖已打包的 Release 应用。验证前请查看[协议和计划](docs/operations.md)、[资源口径](docs/metrics.md)、[适配器与替身](docs/adapter.md)。

## 状态与限制

- C11 核心，AppKit 菜单和系统框架桥接。开发签名仅用于本地验证。没有公证、系统级服务、自动更新或登录项。
- 普通程序支持原生 ARM64 可执行文件、参数数组及本次成果回执。本版以保守的串行次序执行，同一用户是本地信任边界。只运行自己已审查的计划及程序。
- 九槽、完整对照和整对恢复均使用独立夹具。窗口、渲染、受控时间与引擎结果为合成材料。真实引擎和游戏未启动，实际性能与正式资格均未验证。未绑定模板不能直接运行。
- 不能证明的系统指标保留缺测。主机保护依赖明确事件和操作员确认。系统崩溃、物理掉盘和断电后写入完整性未做破坏性实测。脱敏导出请在分享前复核。

## Contributing

Read [AGENTS.md](AGENTS.md) before contributing. Do not use Claude or Claude Code for project development or testing. Use synthetic examples in public contributions and keep machine-specific logs local.

## License

[MIT](LICENSE)
