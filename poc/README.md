# Dirty Frag - PoC 文件说明

本目录包含 Dirty Frag 漏洞的 PoC 代码和工具脚本。

## ⚠️ 免责声明

**这些代码仅用于授权的安全测试和研究目的。**
在未经授权的系统上运行这些代码是违法的。
使用这些代码即表示您确认拥有目标系统的合法测试授权。

## 文件列表

### exp.c
官方 PoC，来自 [V4bel/dirtyfrag](https://github.com/V4bel/dirtyfrag)。
- 语言：C
- 链接：`-lutil`（用于 `forkpty`）
- 功能：链式利用 xfrm-ESP + RxRPC 两个变体获取 root 权限
- 编译：`gcc -O0 -Wall -o exp exp.c -lutil`
- 运行：`./exp`
- 选项：
  - `--force-esp` — 仅尝试 xfrm-ESP 路径
  - `--force-rxrpc` — 仅尝试 RxRPC 路径
  - `--verbose` / `-v` — 详细输出

### check_vulnerable.py
漏洞检测脚本，检查当前系统是否受 Dirty Frag 影响。
- 检查 esp4/esp6/rxrpc 模块状态
- 检查用户命名空间创建能力（ESP 变体前提）
- 检查 AF_RXRPC 套接字可用性（RxRPC 变体前提）
- 检查目标文件可读性（/usr/bin/su、/etc/passwd）

### dirty_frag_exp.py
Python 3 重实现 PoC，功能与 exp.c 完全一致。
- 语言：Python 3.10+（需要 `os.splice`）
- 功能：链式利用 xfrm-ESP + RxRPC 两个变体获取 root 权限
- 依赖：仅标准库（ctypes, struct, socket, mmap, termios, pty）
- 运行：`python3 dirty_frag_exp.py`
- 选项：
  - `--force-esp` — 仅尝试 xfrm-ESP 路径
  - `--force-rxrpc` — 仅尝试 RxRPC 路径
  - `--verbose` / `-v` — 详细输出

### dirty_frag_exp.go
Go 语言重实现 PoC，功能与 exp.c 完全一致。
- 语言：Go 1.21+
- 功能：链式利用 xfrm-ESP + RxRPC 两个变体获取 root 权限
- 依赖：仅 Go 标准库
- 编译：`go build -o dirty_frag_exp dirty_frag_exp.go`
- 运行：`go run dirty_frag_exp.go` 或编译后 `./dirty_frag_exp`
- 选项：
  - `-force-esp` — 仅尝试 xfrm-ESP 路径
  - `-force-rxrpc` — 仅尝试 RxRPC 路径
  - `-v` — 详细输出

### mitigate.sh
一键缓解脚本（需要 root 权限）。
- 黑名单禁用 esp4、esp6、rxrpc 模块
- 卸载已加载的模块
- 清除页缓存
- 更新 initramfs
- 验证缓解是否生效

## 使用方法

### 1. 检查系统是否受影响
```bash
python3 check_vulnerable.py
```

### 2. 应用缓解措施
```bash
sudo bash mitigate.sh
```

### 3. 一行命令缓解（等效）
```bash
sudo sh -c "printf 'install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n' > /etc/modprobe.d/dirtyfrag.conf; rmmod esp4 esp6 rxrpc 2>/dev/null; true"
```

### 4. 清除可能被污染的页缓存
```bash
sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'
```

### 5. PoC 测试（仅限授权环境！）
```bash
# === C 版本（官方 PoC）===
gcc -O0 -Wall -o exp exp.c -lutil
./exp                          # 自动选择最佳变体
./exp --force-esp              # 仅 ESP
./exp --force-rxrpc            # 仅 RxRPC
DIRTYFRAG_VERBOSE=1 ./exp -v  # 详细模式

# === Python 版本 ===
python3 dirty_frag_exp.py                # 自动选择最佳变体
python3 dirty_frag_exp.py --force-esp    # 仅 ESP
python3 dirty_frag_exp.py --force-rxrpc  # 仅 RxRPC
python3 dirty_frag_exp.py -v             # 详细模式

# === Go 版本 ===
go run dirty_frag_exp.go                 # 自动选择最佳变体
go build -o dirty_frag_exp && ./dirty_frag_exp  # 编译后运行
./dirty_frag_exp -force-esp              # 仅 ESP
./dirty_frag_exp -force-rxrpc            # 仅 RxRPC
./dirty_frag_exp -v                      # 详细模式
```

## 技术细节

详细的技术分析和利用机制解读请参见：
- [Exploit Walkthrough](../docs/exploit-walkthrough.md) — 完整的利用机制分析
- [Security Analysis Report](../docs/analysis-report.md) — 综合安全分析报告

## Dirty Frag vs Copy Fail

| 特征 | Copy Fail (CVE-2026-31431) | Dirty Frag |
|---|---|---|
| 子系统 | `crypto/algif_aead` | `xfrm/esp` + `rxrpc` |
| 利用的内核结构 | scatterlist (TX SGL) | skb frag |
| 触发路径 | AF_ALG + splice | XFRM SA/AF_RXRPC + splice |
| 需要命名空间 | 否 | ESP: 是 / RxRPC: 否 |
| 写入原语 | 4 字节任意写入 | ESP: 4字节 / RxRPC: 8字节 |
| 目标文件 | `/usr/bin/su` | ESP: `/usr/bin/su` / RxRPC: `/etc/passwd` |
| 可绕过 Copy Fail 缓解 | N/A | **是**（不依赖 algif_aead） |
