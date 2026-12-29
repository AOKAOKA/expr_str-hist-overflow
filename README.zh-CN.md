# expr_str — Linux 内核 tracefs 直方图堆溢出（无 CVE）

tracefs 直方图表达式拼接函数 `expr_str()` / `expr_field_str()`
（`kernel/trace/trace_events_hist.c`）的无界字符串溢出，完整本地提权利用链。

实测环境：

- **设备**：荣耀 WIN RT（AAK-AN00），Android 17（SDK 37）
- **内核**：`6.6.118-android15-8-g554929766a0d-abogki544555896-4k`（arm64，4K 页，GKI）
- **起点**：shell 域（`uid 2000`，`u:r:shell:s0`，如 `adb shell` / Shizuku）
- **SELinux**：全程 `Enforcing=1`（不写 `selinux_state`，不写 `/sys/fs/selinux/enforce`）
- **结果**：任意内核模块加载 —— `finit_module() == 0`（用只打印一行 `mini init`
  的无害测试模块验证，`/proc/modules` 可见，`enforce=1`），见
  `poc/run-on-honor-winrt.log`

> **状态**：上游已修复。**没有分配 CVE 编号**（2026-12-29 核查，见下文）。
> 本仓库是独立完成的利用代码与分析；上游修复的功劳归原作者。

## 上游修复

- **主线**：`935601a4276f28105498609f7f98aa66e86e9c96`
  *tracing: Bound histogram expression strings with seq_buf*
  （Pengpeng Hou，Steven Rostedt 合入，2026-07-28；首个发布版本 **v7.3**，2026-10-18）
- **6.6.y**：`a9522d5d5d21acef8a2453a4f05012802f188d62`
  （首个发布版本 **v6.6.163**，2026-11-23；v6.6.162 不含）
- **其他 stable**：6.1.193、6.12.117、6.18.61
- **配套补丁**：`988995c055`（Use `__free()` for expr_str() buffer）、
  `a5ca27e8ff1c`（Return `ERR_PTR()` from expr_str()）
- **受影响**：仍是旧版 `expr_str()` 的内核（实测的 6.6.118 就是）

## CVE 状态

**无 CVE 编号**。2026-12-29 核查：

- Linux 内核 CNA 仓库（`git.kernel.org/pub/scm/linux/security/vulns.git`，HEAD
  `e4c0ecd`；`published/2026` 63,079 个文件 + `reserved` / `review` / `rejected` /
  `returned` 全部目录）：搜 `935601a4276f`、`a9522d5d5d21`、
  `Bound histogram expression strings`、`expr_field_str` 及配套提交，**0 命中**
  （阳性对照 `CVE-2026-64028` 正常命中）
- NVD 关键词：`Bound histogram expression strings`、`expr_field_str`、`expr_str`、
  `histogram seq_buf` 均 0 命中
- cvelistV5 / GitHub Advisory Database：无该修复的记录
- OSV 按提交查询：空
- 主线与 6.6.y 提交信息均无 CVE 字样

同文件但**不是同一个 bug** 的 CVE：CVE-2026-64028（`hist_field_name()` 截断返回
NULL）、CVE-2026-97922（histogram var ref 泄漏）、CVE-2026-68283（trigger
private data UAF）、CVE-2026-97934（`STACKTRACE` 直方图键内存破坏）。

## 利用链（一段话）

直方图变量名没有长度限制。先写 T1 `hist:keys=common_pid:<NAME>=size` 注册一个
278 字节名的变量，再写 T2 `hist:keys=common_pid:<var>=3+$<NAME>` 引用它；
`expr_str()` 把 `"3+$" + NAME` 拼进 256 字节的 `kzalloc` 缓冲区，经
`expr_field_str()` 的无界 `strcat()` 溢出 26 字节（FORTIFY 拦不住：独立函数里
`strcat` 编译为 `strlcat(..., SIZE_MAX)`）。溢出改写相邻 `perf_buffer` 的
`nr_pages`（1→51），随后 `PERF_SAMPLE_REGS_USER` 样本写到指定地址
（`data_pages[2]` 来自下一个 kmalloc-256 对象）：先写当前 `cred`
（euid=0、全 caps、SID 保持 shell），再翻两个 SELinux `avc_node`
（在 Enforcing=1 下通过 `capable()` 与 `module_load` 检查）→ 任意模块加载。

详细技术细节见 [WRITEUP.md](WRITEUP.md)（英文）。

## 目录

| 路径 | 内容 |
|---|---|
| `WRITEUP.md` | 完整技术分析（根因、堆布局、利用链、SELinux、CVE 核查） |
| `poc/expr_str_poc.c` | 真机验证用的完整利用源码 |
| `poc/mini.c`、`poc/versions.S`、`poc/sections.S`、`poc/build_mini.sh` | 只打印一行 `mini init` 的测试模块 |
| `poc/run-on-honor-winrt.log` | 真机成功运行日志 |

## 构建与运行

```sh
# 1. 构建 PoC（aarch64 Android/bionic；clang 21 / NDK r30 实测）
clang -O2 -o expr_str_poc poc/expr_str_poc.c

# 2. 构建测试模块（需要 clang + ld.lld）
cd poc && ./build_mini.sh && cd ..

# 3. 推到设备，从 shell 域运行
adb push expr_str_poc /data/local/tmp/expr_str_poc
adb push poc/mini.ko /data/local/tmp/x.ko
adb shell
$ cd /data/local/tmp && chmod 755 expr_str_poc && ./expr_str_poc 2>&1 | tee stage8.log
```

要求：shell 域（uid 2000，`u:r:shell:s0`）、tracefs 挂载在 `/sys/kernel/tracing`、
允许 `perf_event_open`（`perf_event_paranoid <= 1`）、干净启动（未加载 kernelsu）；
PoC 常量（call_site 低 21 位、结构体偏移）针对上述内核构建，其他内核需按自己的
`vmlinux`/BTF 重新取偏移。

## 声明

仅供安全研究与学习，仅用于自有或获授权测试的设备。漏洞已在上游修复，请勿用于
非自有系统。

## 致谢与时间线

- 2026-04 … 06：上游补丁系列（linux-trace-kernel，**Pengpeng Hou**，中科院软件所）
- 2026-07-28：主线提交 `935601a4276f`（Steven Rostedt）
- 2026-10-18：Linux **v7.3**
- 2026-11-23：stable 回移植 `a9522d5d5d21`，**v6.6.163**
- 2026-12-29：独立完成利用链并在荣耀 WIN RT（6.6.118）真机验证；发布本仓库

## 移植与扩展

- **荣耀 Magic7 Pro（6.6.139-g160）** — 全程 enforcing 链扩展到 KernelSU
  late-load 与管理器接管，冷启动 270 ms：
  [`ports/honor-magic7-pro-6.6.139-g160/README.zh-CN.md`](ports/honor-magic7-pro-6.6.139-g160/README.zh-CN.md)
  （镜像：[fvhfn-ai/expr-str-g160-enforcing-chain](https://github.com/fvhfn-ai/expr-str-g160-enforcing-chain)）

## 许可

MIT — 见 [LICENSE](LICENSE)。
