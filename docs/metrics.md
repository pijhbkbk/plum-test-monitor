# 资源采集与负载复算

## 采集方式

`ptm-sampler` 是登录用户下的独立原生进程。它读取本次试验目录的 `pids.txt` 和 `ui.pid`，以进程号与出生微秒核对归属。每次读取资源前后再次核对出生时间。采集器不向目标发信号。每 500 ms 以绝对时钟调度一次，错过的周期如实计数，不补造样本。一个时点内所有角色共享系统快照，原件追加到 `samples.csv`。菜单读取原子替换的 `metrics.txt`。采集器重启时重新建立基线，旧读数仅供追溯。

每个批次固定输出执行器、托管、菜单、目标、后台守护、采集器与 WindowServer 七行。进程退出比采样更快时可能没有任何有效资源样本，启动和退出按执行账本计。采集指标均为辅助信息，不能刷新健康时钟、替代阶段回执或改变分数。

|字段|来源与单位|限制|
|---|---|---|
|unix_ns、mono_ns、awake_ns|CLOCK_REALTIME、CLOCK_MONOTONIC_RAW、CLOCK_UPTIME_RAW，纳秒|墙钟用于定位，差分只用同一单调时钟|
|scheduled_ns、missed、collection_ns|绝对计划时点、跳过周期数、读取耗时纳秒|调度延迟等于 mono_ns 减 scheduled_ns。读取耗时不含写盘|
|proc_mono_ns、proc_awake_ns|进程读数完成时的单调和清醒时钟|系统快照和进程读取存在时间差，不能视为同时发生|
|pid、birth_us、start_ticks、source|libproc 的 BSD 出生时间和 rusage 出生计数|no_pid 表示未连接。denied、identity_changed、denied_or_gone 均无有效数值|
|user_ns、system_ns、cpu_pct|proc_pid_rusage 的 Mach ticks 按 mach_timebase_info 转为纳秒，按单核计算百分比|task_only 时仅使用可得的任务字段。超过 100% 合法。进程变化、时间回退、采样间隔达到 1 秒或两时钟相差达到 10 ms 时重建基线|
|rss_bytes、footprint_bytes、threads、fds|常驻字节、物理足迹字节、线程数、可取得的文件描述符数|描述符列表达到缓存上限 256 项时记 NA，不给截断总数|
|read_bytes、written_bytes、wakes|rusage 累计磁盘读写字节与中断唤醒次数|相邻样本作差，计数回退或来源缺失时相应差分为 NA。写缓存可能稍后才反映|
|queue_peak_bytes|托管者最近一次完成的写入队列峰值，按占用槽位容量折算字节|收尾前可能尚未产生。空闲复验另存当前队列占用|
|ram_bytes、free_bytes、pressure|硬件内存、Mach 空闲页折算字节、内核压力原值|空闲字节未计可回收缓存，不能直接推断可用量|
|swap_used_bytes、swapout_pages|vm.swapusage 已用字节、HOST_VM_INFO64 累计换出页数|换出差分按页计，不能与字节混算|
|power、thermal|IOPowerSources 供电种类、NSProcessInfo 热状态原值|热状态 0 至 3 对应正常、轻微、严重、危急|
|front_pid、displays|NSWorkspace 前台进程号和 CoreGraphics 当前屏幕模式、点、像素、刷新率|只观察采样瞬间的前台应用，无法证明焦点窗口。屏幕模式像素未经面板物理像素校准。刷新率未知记 NA|
|gpu_pct|单个 IOAccelerator 的 Device Utilization %|驱动未暴露、设备不唯一或值越界时记 NA。进程 GPU 和物理逐核 GPU 无可靠映射，均为 NA|
|logical_cpu_pct、raw_ticks_user_system_idle_nice|host_processor_info 每逻辑核用户、系统、空闲、低优先级计数。负载按总增量扣除空闲后除以总增量|IODeviceTree 中 logical-cpu-id 和 cluster-type 同条映射才记录 P 或 E，否则用 ?。总量为零或计数回退时负载为 NA|

WindowServer 的 PID 由系统进程表定位，随后按身份复查。权限不足时保留拒绝状态。程序不安装特权组件，也不请求输入监控或录屏权限。原件保留时间、进程号和环境，按私有资料处理。

## 复验步骤

使用本项目编译的 Release 应用与三个全新、互相独立的路径。先设置 `APP` 为应用绝对路径，`RUN` 和 `CYCLES` 为仓库外两处可新建目录的绝对路径。在源码根执行以下命令。

```sh
python3 -IB tools/overhead.py "$APP" "$RUN"
python3 -IB tools/overhead.py --replay "$RUN"
python3 -IB tests/metrics_cycles.py "$APP" "$CYCLES"
```

第一项交错执行 3 轮，每轮包括仅夹具、后台记录、真实面板与主动导出。每次独立夹具执行 180 组相同整数运算和 15 ms 睡眠请求。面板记录可见时间后在试验结束时退出。主动导出组在夹具运行中发起三次全场导出，结束后再检查 ZIP。脚本只启动应用包内的固定原生组件。输出的 `report.md`、`summary.json` 提供逐次统计、同轮差、总体标准差、P50、P95、P99 和最大值。

第二项读取 `raw/` 的输入摘要、逐间隔计时、进程累计计数及动作时标，核实进程身份、负载一致性、生命周期与时段。统计使用最近秩分位数。时间覆盖从夹具首个工作区间起算，每个批次最多覆盖 500 ms，首样以前不外推。各角色 CPU 与 I/O 只累加能做差的相邻读数。脚本在内存副本中将缺失的逐核 GPU 和 RSS 改为零，必须拒绝两个反例，再核对未修改输入。重算与 `summary.json` 比较，不改写原件。

第三项仅在脚本创建的 fixture 试验中发送模拟裁决。相同后台执行十次故障与一次恢复，期间三次重连面板、六次成对并发导出，核对九个空闲点的实际子进程、队列、文件描述符、内存与实例身份。细节写入 `cycles.json`。RSS、物理足迹变化可能包括文件页和分配器保留。短期持平不能证明长时间无泄漏。
