# Plum Test Monitor

**梅花试验监测器** · Native macOS menu bar app for reproducible test runs on Apple Silicon.

Plum Test Monitor is being built to run local test plans, recover interrupted work and preserve the evidence from every attempt. A report should let another engineer trace a failure to the process, the time window and the next experiment.

## 目标

- **连续试验**　中断后恢复受影响的步骤。独立项目继续执行，反复失败的点位交给人决定。
- **逐进程日志**　追踪启动、输出、退出、控制动作和后继尝试。保留异常前后的软硬件状态。
- **可复核报告**　分别列出首次结果、恢复成本、有效样本与未知事项，给出可验证的工程建议。

## 研发状态

项目处于初始开发阶段。目标为 C11 核心和轻量 AppKit 菜单栏界面。首批回归采用隔离测试程序与受控事件回放。真实引擎性能验收另行安排。

## Contributing

Read [AGENTS.md](AGENTS.md) before contributing. Do not use Claude or Claude Code for project development or testing. Use synthetic examples in public contributions and keep machine-specific logs local.

## License

[MIT](LICENSE)
