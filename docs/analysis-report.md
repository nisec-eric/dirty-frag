# Dirty Frag 安全分析报告

> **报告日期**：2026-05-08  
> **分析人员**：安全研究分析  
> **漏洞别名**：Dirty Frag  
> **公开披露日期**：2026-05-07

---

## 一、漏洞概览

| 项目 | 详情 |
|---|---|
| **CVE ID** | 未分配（因第三方提前泄露， embargo 被打破） |
| **别名** | "Dirty Frag" |
| **漏洞类型** | Linux 内核本地权限提升 (LPE) / 页缓存任意写入 |
| **CVSS v3.1** | **~7.8 (HIGH)** — `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`（估算，与 Copy Fail 同类） |
| **CWE** | CWE-669 (Incorrect Resource Transfer Between Spheres) |
| **影响组件** | `net/ipv4/esp4.c`、`net/ipv6/esp6.c`、`net/rxrpc/rxkad.c` |
| **变体 1** | xfrm-ESP 页缓存写入，引入于 commit `cac2661c53f3` (2017-01-17) |
| **变体 2** | RxRPC 页缓存写入，引入于 commit `2dc334f1a63a` (2023-06) |
| **有效存活期** | ~9 年 |
| **修复（ESP）** | 上游 commit `f4c50a4034e62ab75f1d5cdd191dd5f9c77fdff4` |
| **修复（RxRPC）** | 已提交补丁，等待上游合并 |
| **发现者** | Hyunwoo Kim (@v4bel) |
| **官方页面** | [dirtyfrag.io](https://dirtyfrag.io) |
| **PoC 仓库** | [V4bel/dirtyfrag](https://github.com/V4bel/dirtyfrag) |

---

## 二、技术根因分析

### 2.1 共享攻击模式：splice + skb frag + 原地加密

Dirty Frag 不是单一的漏洞，而是**同一类缺陷在两个独立子系统中的实例化**。两个变体共享完全一致的攻击原语：

```
┌────────────────────────────────────────────────────────────┐
│           Dirty Frag 共享攻击模式（skb frag 页缓存写入）    │
└────────────────────────────────────────────────────────────┘

  (1) splice() 系统调用
      │  将页缓存页面（page cache pages）直接植入 skb 的 frag 槽
      │  splice_to_socket() 自动设置 MSG_SPLICE_PAGES 标志
      │  → 页缓存页作为 skb_frag_t 引用挂入 skb，无需拷贝
      ▼
  (2) 内核网络栈接收数据包
      │  对 skb frag 中的数据执行"原地加密操作"
      │  → crypto_authenc_esn_decrypt() 或 rxkad_verify_packet_1()
      │  → 直接修改 frag 指向的页缓存页面
      ▼
  (3) 结果：页缓存被污染
     被修改的页缓存页面 = 目标文件在内存中的缓存副本
     → 后续 read/mmap 读取该文件时看到被篡改的内容
     → 不触碰磁盘，传统文件完整性检测在页缓存回收前无法发现
```

**核心问题**：内核在网络数据包处理路径中，对 skb frag 执行原地加密时，没有检查 frag 页面是否来自页缓存。`splice()` 将页缓存页面作为 frag 挂入 skb 后，加密操作的 STORE 指令直接修改页缓存中的文件内容。

与 Copy Fail (CVE-2026-31431) 利用 `algif_aead` 的 scatterlist 暂存写入不同，Dirty Frag 利用 `sk_buff` 的 frag 结构。**即使已禁用 `algif_aead` 模块来缓解 Copy Fail，Dirty Frag 仍然有效**。

### 2.2 变体一：xfrm-ESP 页缓存写入

#### 漏洞引入

2017 年 1 月 17 日，commit `cac2661c53f3` 为 ESP（IPsec Encapsulating Security Payload）处理路径引入了一个优化：当 skb 没有碎片列表（frag_list）时，跳过 `skb_cow_data()` 调用，直接在原始 skb 上执行加密操作。

```c
// net/ipv4/esp4.c — 引入漏洞的条件分支（简化）
if (!skb_has_frag_list(skb)) {
    // 跳过 skb_cow_data() — 不再为加密操作创建数据副本
    // 直接在原始 frag 页面上执行 crypto_authenc_esn_decrypt
    nfrags = skb_shinfo(skb)->nr_frags;
}
```

问题在于：这个条件**只检查了 frag_list 是否存在，没有检查 frag 页面是否被共享**。当 frag 页面来自页缓存时（通过 splice 植入），跳过 COW 意味着加密操作的写入会直接落在页缓存上。

#### 写入机制：authencesn 暂存写入

ESP 使用 `authencesn` 加密模板（AEAD 模式，支持扩展序列号 ESN）。在解密过程中，`authencesn` 会执行一个暂存写入操作：

```c
// crypto/authencesn.c 中的关键操作（简化）
// 步骤 1：从目标缓冲区读取 8 字节 ESN 信息
scatterwalk_map_and_copy(tmp, dst, 0, 8, 0);

// 步骤 2：临时覆盖 dst[4..7]（后续会恢复）
scatterwalk_map_and_copy(tmp, dst, 4, 4, 1);

// 步骤 3（漏洞触发点）：向 dst[assoclen + cryptlen] 写入 4 字节
scatterwalk_map_and_copy(tmp + 1, dst, assoclen + cryptlen, 4, 1);
//                              ↑ 写入值来自 tmp+1 = seq_hi
```

第三个调用是漏洞触发点。它向 `dst[assoclen + cryptlen]` 位置写入 4 字节，当 `dst` 指向页缓存页面时，这 4 字节直接落入了文件的内存缓存副本。原始字节**永远不会被恢复**。

#### 攻击者可控的写入值

写入的 4 字节来自 SA（Security Association）的 ESN 重放状态中的 `seq_hi` 字段：

```c
// XFRM SA 注册时通过 netlink 属性设置
struct xfrm_replay_state_esn {
    uint32_t bmp_len;
    uint32_t oseq, seq, oseq_hi, seq_hi;  // ← seq_hi 由攻击者控制
    uint32_t replay_window;
    uint32_t bmp[0];
};
// 通过 XFRMA_REPLAY_ESN_VAL netlink 属性传递
```

攻击者通过 `XFRM_MSG_NEWSA` netlink 消息注册 XFRM SA 时，可以在 `XFRMA_REPLAY_ESN_VAL` 属性中设置任意的 `seq_hi` 值。每次触发写入时，这 4 字节就是 `seq_hi` 的大端序表示。

#### ESP 变体的前提条件

| 条件 | 说明 |
|---|---|
| CAP_NET_ADMIN | 注册 XFRM SA 需要此能力。通过 `unshare(CLONE_NEWUSER \| CLONE_NEWNET)` 获取用户命名空间内的 CAP_NET_ADMIN |
| 用户命名空间 | 需要 `unshare` 创建新的 user + net 命名空间。Ubuntu 默认的 AppArmor 配置会阻止 `unshare`，因此 ESP 变体在 Ubuntu 上可能失败 |
| UDP 封装 | 使用 `UDP_ENCAP_ESPINUDP`（端口 4500）将 UDP 数据包路由到 XFRM ESP 处理路径：`xfrm4_udp_encap_rcv() → xfrm_input() → esp_input()` |
| 目标文件 | `/usr/bin/su`（SUID root 二进制文件） |

#### ESP 变体的利用过程

```
STAGE 1: ESP 变体（需要用户命名空间）

  unshare(CLONE_NEWUSER | CLONE_NEWNET)
       ├─ 安装 48 个 XFRM SA，每个 seq_hi = shell_elf[i*4..i*4+3]
       │   SA 参数: hmac(sha256) + cbc(aes), ESN 模式, UDP 封装端口 4500
       │
       ├─ 对每个 SA 执行一次写入：
       │   vmsplice(ESP头) → pipe;  splice(/usr/bin/su) → pipe
       │   splice(pipe → UDP socket) → MSG_SPLICE_PAGES
       │   → 内核: UDP:4500 → xfrm4_udp_encap_rcv → esp_input
       │   → 跳过 skb_cow_data() → authencesn: 4B seq_hi → 页缓存
       │
       └─ 48 × 4B = 192B ELF shellcode 覆盖 /usr/bin/su
           → execve("/usr/bin/su") → root shell
```

192 字节的 shellcode 是一个最小化 x86_64 ELF。入口点偏移 0x78 处执行 `setgid(0); setuid(0); setgroups(0, NULL); execve("/bin/sh", NULL, envp)`。

### 2.3 变体二：RxRPC 页缓存写入

#### 漏洞引入

2023 年 6 月，commit `2dc334f1a63a` 在 RxRPC 的 `rxkad` 安全模块中引入了类似的问题。`rxkad_verify_packet_1()` 函数在验证数据包时，对 skb frag 执行原地 PCBC-FCrypt 解密操作，没有检查 frag 页面是否来自页缓存。

#### 写入机制：PCBC-FCrypt 原地解密

`rxkad_verify_packet_1()` 对数据包执行认证解密以校验校验和：

```c
// net/rxrpc/rxkad.c — rxkad_verify_packet_1() 关键操作（简化）
// 对 skb frag 中的数据执行 PCBC(fcrypt) 解密
// IV = 0 (csum_iv)，单块 8 字节操作
// PCBC 模式 + IV=0 + 单块 = 等价于 fcrypt_decrypt(C, K)
// → 直接在 frag 页面上原地执行，STORE 写入页缓存
```

PCBC（Propagating Cipher Block Chaining）模式在 IV 为零且只有一个 8 字节块的情况下，退化为简单的 FCrypt 块解密：`P = fcrypt_decrypt(C, K)`。这意味着**STORE 的值不是攻击者直接控制的**，而是 `fcrypt_decrypt(C, K)` 的结果，其中 `C` 是目标文件偏移处的原始字节，`K` 是攻击者选择的 8 字节会话密钥。

#### fcrypt 暴力破解

由于 STORE 值是 `fcrypt_decrypt(C, K)` 而非直接可控，攻击者需要在用户空间暴力搜索密钥 K，使得解密结果满足特定约束：

```
暴力搜索流程（RxRPC 变体）：

  输入：
    C = 目标文件偏移处的 8 字节原始内容（攻击者可读）
    约束 = 解密结果 P 的特定字节必须匹配目标值

  搜索空间：
    K ∈ {0..2^64 - 1}（8 字节密钥，64-bit 空间）

  约束示例（/etc/passwd 修改，3 次 splice）：
    splice A @ offset 4: P_A[0..1] = "::"   → 概率 ~1.5×10⁻⁵（2 字节约束）
    splice B @ offset 6: P_B[0..1] = "0:"   → 概率 ~1.5×10⁻⁵
    splice C @ offset 8: P_C[0..7] = "0:GGGGG:" → 概率 ~5.4×10⁻⁸（6 字节约束）

  搜索速度：
    ~18M/s（用户空间 fcrypt 计算）
    约束最松的 splice A/B：~1 秒内找到
    约束最严的 splice C：~分钟级

  优势：
    搜索完全在用户空间进行，不触发任何内核操作
    → 确定性找到，非概率性
```

#### 密文链式修正

三次 splice 操作的目标区域有重叠，需要链式修正密文。最终状态由 last-write-wins 语义决定：

```
/etc/passwd 第一行："root:x:0:0:root:/root:/bin/bash\n"

splice A @ offset 4, 长度 8  → 覆盖 chars 4..11
splice B @ offset 6, 长度 8  → 覆盖 chars 6..13  （覆盖 A 的 6..11）
splice C @ offset 8, 长度 8  → 覆盖 chars 8..15  （覆盖 A/B 的 8..13）

最终：chars 4..5 = "::", chars 6..7 = "0:", chars 8..15 = "0:GGGGG:"
结果："root::0:0:GGGGG:/root:/bin/bash" → uid=0, gid=0, 密码字段为空

关键：splice A 执行后，offset 6..11 变为 P_A[2..7]
因此 splice B 的密文 = P_A[2..8] || Cb[6..8]（而非原始 Cb）
同理 splice C 的密文 = P_B[2..8] || Cc[6..8]
```

#### RxRPC 变体的前提条件

| 条件 | 说明 |
|---|---|
| 无特权要求 | 不需要用户命名空间，不需要任何 capability |
| 模块自动加载 | `socket(AF_RXRPC)` 触发 `MODULE_ALIAS_NETPROTO(PF_RXRPC)` 自动加载 `rxrpc.ko`（Ubuntu 默认行为） |
| 目标文件 | `/etc/passwd`（任何用户可读） |
| 会话密钥注册 | 通过 `add_key("rxrpc", ...)` 系统调用注册 rxkad v1 token，包含攻击者选择的 8 字节会话密钥 |

#### RxRPC 变体的利用过程

```
STAGE 2: RxRPC 变体（无需任何特权）

  socket(AF_RXRPC) → 自动加载 rxrpc.ko
       │
       ├─ 读取 /etc/passwd 偏移 4/6/8 处的 3 组 8 字节密文
       ├─ 用户空间暴力搜索 fcrypt 密钥 K_A, K_B, K_C（~18M/s）
       │
       ├─ 三次内核触发（A → B → C 顺序，last-write-wins）：
       │   (a) add_key("rxrpc") 注册包含 K 的 token
       │   (b) 建立 AF_RXRPC 客户端 + UDP 伪服务器
       │   (c) CHALLENGE → RESPONSE 握手
       │   (d) vmsplice(wire_header) + splice(/etc/passwd) → pipe → UDP
       │   (e) 内核: rxkad_verify_packet_1() → PCBC(fcrypt) → 8B STORE
       │
       └─ "root:x:0:0:..." → "root::0:0:GGGGG:/root:/bin/bash"
           → execve("/usr/bin/su") → PAM nullok → root shell
```

### 2.4 双变体链式策略

Dirty Frag 的独特之处在于**链式组合两个独立变体**以覆盖所有主流发行版：

```
┌─────────────────────────────────────────────────────────────┐
│              Dirty Frag 链式利用策略                         │
│           "两个缺陷，每个发行版，root 权限"                  │
└─────────────────────────────────────────────────────────────┘

  [非特权本地用户] (uid=1000, 无特殊 capability)
       │
       ├─ STAGE 1: 尝试 ESP 变体
       │  unshare(CLONE_NEWUSER | CLONE_NEWNET)
       │  ├─ 成功 → 48 次 splice 触发 → 覆写 /usr/bin/su → root
       │  └─ 失败（AppArmor 阻止 unshare 等） → 继续 STAGE 2
       │
       ├─ STAGE 2: 回退 RxRPC 变体
       │  无需任何特权
       │  ├─ 暴力搜索 3 个 fcrypt 密钥（用户空间，~18M/s）
       │  ├─ 3 次 splice 触发 → 修改 /etc/passwd → root
       │  └─ RxRPC 模块自动加载 → 无需任何特权
       │
       ▼
  ╔═══════════════════════╗
  ║   ROOT ACCESS GRANTED ║
  ╚═══════════════════════╝
```

ESP 变体在大多数发行版上有效，但在 Ubuntu 上因 AppArmor 阻止 `unshare` 而失败。RxRPC 变体不需要任何特权，覆盖了 Ubuntu 和其他限制用户命名空间的系统。两者组合，实现**所有主流 Linux 发行版**的 100% 可靠提权。

### 2.5 与历史漏洞对比

| 特征 | Dirty Pipe (CVE-2022-0847) | Copy Fail (CVE-2026-31431) | **Dirty Frag** |
|---|---|---|---|
| 子系统 | `pipe_buffer` | `crypto/algif_aead` | **`xfrm/esp` + `rxrpc`** |
| 竞态条件 | 无 | 无 | **无** |
| 利用的内核结构 | pipe 页面 | scatterlist (TX SGL) | **skb frag** |
| 链式原语数量 | 1 | 1 | **2（ESP + RxRPC）** |
| 需要命名空间 | 否 | 否 | **ESP: 是 / RxRPC: 否** |
| 可绕过 Copy Fail 缓解 | N/A | N/A | **是**（不依赖 algif_aead） |
| 可靠性 | ~100% | 100% | **100%, 确定性** |
| 影响窗口 | 2020→2022 (2年) | 2017→2026 (9年) | **2017→2026 (9年)** |
| 磁盘修改 | 无 | 无 | **无** |
| 跨容器 | 是 | 是 | **是** |
| 按发行版适配 | 不需要 | 不需要 | **不需要** |

---

## 三、影响范围

### 3.1 受影响系统

**凡是运行 2017 年（ESP）/ 2023 年（RxRPC）至补丁发布之间编译的内核的 Linux 系统，均受至少一个变体影响。**

**已直接验证的发行版**：

| 发行版 | 内核版本 | ESP | RxRPC |
|---|---|---|---|
| Ubuntu 24.04.4 LTS | 6.17.0-23 | 受限 | 有效 |
| RHEL 10.1 | 6.12.0-124 | 有效 | 有效 |
| openSUSE Tumbleweed | 7.0.2 | 有效 | 有效 |
| CentOS Stream 10 | 6.12.0-224 | 有效 | 有效 |
| AlmaLinux 10 | 6.12.x | 有效 | 有效 |
| Fedora 44 | 6.19.14 | 有效 | 有效 |

其他受影响但未逐一验证的：Debian、Arch、Rocky、Oracle Linux、Amazon Linux 等。

### 3.2 各发行版补丁状态

| 发行版 | ESP 修复 | RxRPC 修复 | 备注 |
|---|---|---|---|
| **主线内核** | ✅ 已修复 | 待合并 | ESP 补丁已合入 net 分支 |
| **Ubuntu 24.04 LTS** | ⚠️ Pending | ⚠️ Pending | RxRPC 模块自动加载，风险高 |
| **RHEL/CentOS/Alma 10** | 推进中 | 推进中 | 补丁已提交 |
| **Fedora 44+** | 推进中 | 推进中 | 跟随主线内核 |
| **openSUSE TW** | 推进中 | 推进中 | 滚动更新预计很快跟进 |
| **Debian Stable** | ⚠️ Pending | ⚠️ Pending | 评估中 |
| **Amazon Linux** | ⚠️ Pending | ⚠️ Pending | 所有版本评估中 |
| **Android** | ✅ 低风险 | ✅ 低风险 | 通常不启用 ESP 用户接口或 RxRPC |

### 3.3 ESP 上游补丁内容

修复 commit `f4c50a4034e62ab75f1d5cdd191dd5f9c77fdff4` 对 `esp4.c` 和 `esp6.c` 做了最小化修改：

```diff
--- a/net/ipv4/esp4.c
+++ b/net/ipv4/esp4.c
@@ ...
-		} else if (!skb_has_frag_list(skb)) {
+		} else if (!skb_has_frag_list(skb) &&
+			   !skb_has_shared_frag(skb)) {
```

补丁在原有的 `!skb_has_frag_list()` 条件上增加了 `!skb_has_shared_frag()` 检查。当 skb 的 frag 页面被共享（如来自页缓存）时，不再跳过 `skb_cow_data()`，确保加密操作在独立的副本上执行。`esp6.c` 做了相同的修改。

### 3.4 按场景的风险评估

| 场景 | 风险等级 | 说明 |
|---|---|---|
| **多租户 Linux 主机** | 🔴 **高** | 共享开发机、Jump Host、构建服务器。任何用户可提升为 root |
| **Kubernetes/容器集群** | 🔴 **高** | 页缓存在主机上共享，Pod 可逃逸并跨租户边界 |
| **CI/CD Runner** | 🔴 **高** | GitHub Actions 自托管 Runner、GitLab Runner、Jenkins Agent。恶意 PR 可获取 root |
| **云 SaaS（运行用户代码）** | 🔴 **高** | Notebook/Jupyter、Agent 沙箱、Serverless。租户可成为主机 root |
| **Ubuntu 生产服务器** | 🔴 **高** | AppArmor 阻止 ESP 变体，但 RxRPC 回退路径完全有效且无需任何特权 |
| **标准 Linux 服务器** | 🟡 **中** | 需与其他 RCE 或凭据窃取链接利用 |
| **单用户工作站/笔记本** | 🟢 **低-中** | 本身已是唯一用户，但任何本地代码执行即 root |

---

## 四、修复方案

### 4.1 Linux 主机修复

#### 方法一：内核升级（推荐 ✅）

升级内核到包含 ESP 修复 commit `f4c50a4034e62ab75f1d5cdd191dd5f9c77fdff4` 的版本：

```bash
# Ubuntu/Debian
sudo apt update && sudo apt upgrade linux-image-*

# RHEL/CentOS/Rocky/Alma
sudo dnf update kernel

# SUSE
sudo zypper update kernel-default

# Fedora
sudo dnf update kernel

# Arch Linux
sudo pacman -Syu linux

# 升级后重启
sudo reboot

# 验证（运行检测脚本）
python3 poc/check_vulnerable.py
```

#### 方法二：临时缓解（无法立即打补丁时 ⚡）

**禁用 `esp4`、`esp6`、`rxrpc` 内核模块**：

```bash
# 一行命令缓解
sudo sh -c "printf 'install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n' > /etc/modprobe.d/dirtyfrag.conf; rmmod esp4 esp6 rxrpc 2>/dev/null; true"

# 清除可能被污染的页缓存
sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'

# 更新 initramfs（Debian/Ubuntu）
sudo update-initramfs -u
# 或 RHEL/CentOS:
sudo dracut -f
```

**禁用影响评估**：

- ✅ **不影响**：绝大多数服务器。SSH、TLS、HTTP 等网络服务完全不受影响
- ⚠️ **可能影响**：IPsec VPN 用户空间接口（strongSwan 等）、AFS 文件系统客户端
- 🔍 **验证**：`python3 poc/check_vulnerable.py`（Exit code 1 = 已保护）

#### 方法三：Seccomp 阻止（容器/沙箱推荐 🛡️）

在 Seccomp 配置中同时阻止 `socket(AF_RXRPC, ...)` 和 `unshare(CLONE_NEWUSER | CLONE_NEWNET)`：

```json
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
  "syscalls": [
    {
      "names": ["socket"],
      "action": "SCMP_ACT_ERRNO",
      "args": [
        { "index": 0, "op": "SCMP_CMP_EQ", "value": 33 },
        { "index": 1, "op": "SCMP_CMP_EQ", "value": 2 }
      ]
    },
    {
      "names": ["unshare"],
      "action": "SCMP_ACT_ERRNO",
      "args": [
        { "index": 0, "op": "SCMP_CMP_EQ", "value": 1073741824 }
      ]
    }
  ]
}
```

第一条规则阻止 AF_RXRPC（33）套接字，阻断 RxRPC 变体。第二条阻止 CLONE_NEWUSER 的 unshare，阻断 ESP 变体。

---

### 4.2 Kubernetes 集群修复

**节点级紧急缓解**：

```bash
# 在所有节点上禁用脆弱模块（同方法二的一行命令）
sudo sh -c "printf 'install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n' > /etc/modprobe.d/dirtyfrag.conf; rmmod esp4 esp6 rxrpc 2>/dev/null; true"

# 滚动更新节点内核
# EKS: 更新节点组到包含补丁的 AMI
# GKE: gcloud container clusters upgrade CLUSTER_NAME --node-pool=POOL_NAME
```

**Pod 级防护**：使用上面的 Seccomp 配置文件保存到 `/var/lib/kubelet/seccomp/`，在 Pod Spec 中引用：

```yaml
spec:
  securityContext:
    seccompProfile:
      type: Localhost
      localhostProfile: seccomp-dirtyfrag-mitigation.json
  containers:
  - name: app
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
```

**纵深防御层**：Seccomp + Pod Security Standards (Restricted) + 节点内核升级 + Network Policy + 只读文件系统 + 非 root 容器。

---

### 4.3 Docker 修复

```bash
# 升级主机内核（容器共享主机内核！）
sudo apt update && sudo apt upgrade linux-image-*
# 禁用脆弱模块（同上）
```

**Docker Compose 加固**：

```yaml
services:
  app:
    security_opt:
      - no-new-privileges:true
      - seccomp:seccomp-dirtyfrag-mitigation.json
    cap_drop: [ALL]
    read_only: true
```

> **注意**：Rootless 容器中 ESP 变体可能受限，但 RxRPC 变体不需要任何特权，仍可从容器内触发。**建议仍升级主机内核**。

---

## 五、检测与监控

### 5.1 漏洞利用检测

```bash
# 监控 AF_RXRPC 套接字和脆弱模块
ss -xa | grep -i rxrpc
cat /proc/modules | grep -E 'esp4|esp6|rxrpc'
dmesg | grep -iE "esp|rxrpc|rxkad|xfrm.*error"

# 文件完整性检查（仅页缓存仍被污染时有效）
sha256sum /usr/bin/su /etc/passwd    # 与已知良好基线比较

# 检查 root 密码字段（不应为空）
getent passwd root | cut -d: -f2     # 应为 "x" 或 "*"

# 持续完整性监控
# 使用 AIDE/Tripwire/Samhain
```

### 5.2 审计规则

```bash
# AF_RXRPC 套接字创建
auditctl -a always,exit -F arch=b64 -S socket -F a0=33 -F a1=2 -k dirtyfrag_rxrpc

# XFRM SA 注册（ESP 变体前置）
auditctl -a always,exit -F arch=b64 -S socket -F a0=16 -F a1=3 -k dirtyfrag_xfrm

# RxRPC 密钥注册
auditctl -a always,exit -F arch=b64 -S add_key -k dirtyfrag_key

# 查看审计日志
ausearch -k dirtyfrag_rxrpc dirtyfrag_xfrm dirtyfrag_key
```

### 5.3 SELinux/AppArmor 策略

```bash
# AppArmor: deny network rxrpc,
# SELinux: 编写自定义策略限制 rxrpc_socket 权限
```

---

## 六、信息披露时间线

| 日期 | 事件 |
|---|---|
| 2017-01-17 | ESP 变体引入。commit `cac2661c53f3` 合并入主线内核，优化 ESP 处理跳过 `skb_cow_data()` |
| 2023-06 | RxRPC 变体引入。commit `2dc334f1a63a` 合并入主线内核 |
| 2026-04 | Hyunwoo Kim (@v4bel) 向 Linux 内核安全团队报告两个漏洞 |
| 2026-04 | 内核团队确认并开始开发修复补丁 |
| 2026-04 | ESP 修复补丁 commit `f4c50a4034e62ab75f1d5cdd191dd5f9c77fdff4` 提交并评审 |
| 2026-05-07 | 第三方提前泄露漏洞信息，embargo 被打破 |
| 2026-05-07 | 公开披露。oss-security 邮件列表发布公告，dirtyfrag.io 上线 |
| 2026-05-07 | ESP 修复合入上游 net 分支。RxRPC 修复补丁已提交，等待合并 |
| 2026-05-08 | 各发行版持续推送补丁和安全公告 |

> ⚠️ 由于 embargo 被第三方打破，CVE 编号未能正常分配。这是漏洞披露流程中罕见的遗憾事件。

---

## 七、总结与建议

### 紧急行动清单（按优先级）

| 优先级 | 行动 | 时间要求 |
|---|---|---|
| 🔴 P0 | 在所有多租户/容器主机上禁用 `esp4`、`esp6`、`rxrpc` 模块 | 立即 |
| 🔴 P0 | CI Runner 和构建服务器 添加 Seccomp 规则阻止 AF_RXRPC 和 unshare | 立即 |
| 🔴 P1 | 升级所有生产节点的内核到已补丁版本 | 24h 内 |
| 🟡 P2 | 审查 K8s/Docker 安全策略，启用 Pod Security Standards | 本周内 |
| 🟡 P2 | 部署文件完整性监控和 AF_RXRPC/ESP 审计规则 | 本周内 |
| 🟡 P2 | 清除可能被污染的页缓存（`echo 3 > /proc/sys/vm/drop_caches`） | 本周内 |
| 🟢 P3 | 跟踪各发行版安全公告，确认 RxRPC 补丁合并进度 | 持续 |

### 关键要点

1. **两个独立缺陷的组合实现全覆盖**：ESP 变体覆盖大多数发行版，RxRPC 变体覆盖 Ubuntu 等 AppArmor 限制环境。两者组合后没有任何主流发行版可以幸免

2. **页缓存是共享的攻击面**：容器隔离在此漏洞面前无效。页缓存在主机层面共享，Pod 内的攻击可以直接修改主机上任何可读文件的内容。这是**容器逃逸原语**

3. **绕过 Copy Fail 缓解措施**：Dirty Frag 利用 `skb frag` 而非 `algif_aead` 的 scatterlist。已经部署了 Copy Fail 缓解（禁用 `algif_aead`）的系统仍然完全脆弱

4. **隐蔽性极高**：不修改磁盘文件。传统文件完整性工具（AIDE、Tripwire）在页缓存被回收（`drop_caches` 或内存压力）后无法检测到攻击痕迹

5. **RxRPC 变体门槛极低**：不需要任何特权、命名空间或特殊能力。`socket(AF_RXRPC)` 自动触发模块加载，`add_key("rxrpc")` 注册攻击者密钥，三次 splice 触发即可修改 `/etc/passwd`

6. **缓解措施破坏性低**：禁用 `esp4`、`esp6`、`rxrpc` 对绝大多数服务器无功能影响。除非你的环境使用了 IPsec VPN 用户空间接口或 AFS 文件系统，否则可以安全禁用

---

## 参考资料

- [Dirty Frag 官方页面](https://dirtyfrag.io) — 漏洞详情和 PoC
- [V4bel/dirtyfrag GitHub 仓库](https://github.com/V4bel/dirtyfrag) — 官方 PoC 代码
- [oss-security 邮件列表公告](https://www.openwall.com/lists/oss-security/2026/05/07/8) — 公开披露
- [上游 ESP 修复 commit f4c50a40](https://git.kernel.org/pub/scm/linux/kernel/git/netdev/net.git/commit/?id=f4c50a4034e62ab75f1d5cdd191dd5f9c77fdff4)
- [RxRPC 修复补丁提交](https://lore.kernel.org/all/afKV2zGR6rrelPC7@v4bel/)
- [LWN: Dirty Frag: a zero-day universal Linux LPE](https://lwn.net/Articles/1071719/)
- [CloudLinux 安全公告](https://blog.cloudlinux.com/dirty-frag-mitigation-and-kernel-update)
- [AlmaLinux 安全公告](https://almalinux.org/blog/2026-05-07-dirty-frag/)
- [Copy Fail (CVE-2026-31431)](https://copy.fail/) — 同类漏洞，不同子系统
