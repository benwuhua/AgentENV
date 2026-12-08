# Firecracker 临时内存快照的 4 KiB LZ4 追加写

在高密度 `pause/resume` 回放中，同一沙箱会多次暂停。每次暂停只需保存客体自上次快照以来改写的页。设置 `AENV_RC1_MEMORY_STORE=page-lz4` 后，server 在沙箱的 `mem_overlaybd/upper.data` 旁创建页表和数据文件。写入粒度与 Firecracker 的 4 KiB 脏页一致，覆写一页即可追加它的新内容，无须回读相邻页。只读模板继续由多个沙箱共享。

![逻辑页 P7 第一次暂停时以 300 B 的 LZ4 载荷写入段 A，第二次以 4096 B 的 RAW 载荷追加到段 B。恢复时页表指向 B。后台搬走 A 中仍有效的 P3 后，才对整个 A 打洞。](page-lz4-overwrite.png)

沿着图里的 **P7** 看两次暂停。第一次，P7 的重复内容压到 300 B（示例值）。第二次，同一页改成难以压缩的内容，写端把 4,096 B 原文追加到段 B，并将 P7 的页表项指向新地址。恢复时只读新版本。此时旧的 300 B 已失效，但段 A 中的 P3 仍然有效。

## 一次暂停写到哪里，恢复又从哪里读

<details>
<summary>展开写入和恢复时访问的文件</summary>

```mermaid
flowchart LR
    subgraph W["pause · server"]
        direction TB
        P["取得 Firecracker 脏页及偏移"] --> B["每批最多 4 MiB，逐页编码"]
        B -->|有载荷| D["追加到 upper.page-data"]
        D --> M["发布页表到 upper.page-map"]
        B -->|全零批| M
        M --> I["整次写完后更新 upper.index"]
    end
    subgraph R["resume · ublk-daemon"]
        direction TB
        Q{"upper.index 是否覆盖该页？"}
        Q -->|否| L["读共享模板 lower"]
        Q -->|是| U["查 upper.page-map"]
        U -->|ZERO| Z["直接返回零"]
        U -->|RAW 或 LZ4| A["从 upper.page-data 读载荷并还原"]
    end
    W --> R
```

</details>

| 一次 4 KiB 页编码的结果 | 写入 `upper.page-data` | 恢复时 |
|---|---:|---|
| 全零，记 `ZERO` | 0 B | 返回全零，可覆盖模板中的非零页 |
| LZ4 结果 ≤ 3,840 B，记 `LZ4` | 实际压缩长度 | 解压出恰好 4,096 B |
| LZ4 超出预算，记 `RAW` | 原样 4,096 B | 复制原始字节 |

**写入顺序。** server 将脏页缓冲的所有权交给 `spawn_blocking`。编码在独占锁外完成。取得独占锁后，先写载荷，再发布页表和段元数据。每批最多形成两个连续写区间，全零批只更新元数据。返回的输入缓冲可供下一批复用。整次暂停完成脏页写入并更新稀疏索引后，才调度后台回收。[暂停写入入口](../../../../src/sandbox/firecracker/memory_snapshot.rs) · [编码与追加写实现](../../../../storage/overlaybd/src/page_upper.rs)

**恢复读取。** `upper.index` 决定哪些逻辑范围覆盖模板，`upper.page-map` 记录这些页的编码及物理位置。原生 `upper.data` 的首个 4 KiB 是 LSMT 头部。对 upper 载荷的读取与解压在 `spawn_blocking` 中进行，读锁覆盖查表、`pread` 和解码。请求内物理偏移连续的载荷最多合并为 64 KiB 一次读取，最后裁剪到调用方所需字节。[OverlayBD 打开与选层](../../../../storage/overlaybd/src/image/image_file.rs) · [页读取实现](../../../../storage/overlaybd/src/page_upper.rs)

## 为什么覆写一页后，磁盘不会立刻变小

图中斜线标出的旧 P7 仍占空间，段 A 的活字节减少了 300 B。等到后台选中 A，搬走 P3 等剩余活页并更新它们的页表项后，A 才可以整段打洞。这里的“打洞”是请求 ext4 释放文件这一段的物理块。文件的逻辑长度保留，A 的段号可用于后续追加。

<details>
<summary>展开后台回收的触发条件</summary>

```mermaid
flowchart TD
    S["已封口的 4 MiB 段"] --> E{"还有活页？"}
    E -->|否| H["整段打洞，归还物理块"]
    H --> F["段号进入空闲链表，后续追加可复用"]
    E -->|是| C{"达到容量门槛且死字节超过 40%？"}
    C -->|是| V["选择活字节比例最低的段"]
    V --> T["持独占锁搬移活页并更新页表"]
    T --> E
    C -->|否| K["保留原段，等待后续覆写"]
```

</details>

空间门槛同时要求已分配段数大于 16、载荷文件的物理占用大于 64 MiB。完全空的已封口段可直接回收。一次持锁最多搬移 128 页、256 KiB 编码载荷，保留原编码。后台回收按页表 inode 合并通知，进程内最多并行 4 个任务。`punches` 统计成功整段打洞，`moved_pages` 统计搬迁页数，`reuses` 统计从空闲链表取得段号的次数。

## 锁、缓存与格式边界

| 审查点 | 实现保证 |
|---|---|
| 读写互斥 | 同一个 `Core` 先取本地读写锁。首个本地读者在持久页表 FD 上取 `LOCK_SH`，最后一个读者释放。写端与 GC 使用 `LOCK_EX`。独立打开的实例各持有一个打开文件描述，跨进程的读写同样由 Linux `flock` 仲裁。 |
| 暂停时复用映射 | server 按规范化路径复用写端。命中时校验原生文件、页表、载荷的设备号、inode 和链接状态，并校验原生文件大小。读取上限取打开时保存的 `native_size`。 |
| 沙箱销毁 | Firecracker 有两处、持久化层有两处在删除或移走目录前调用 `evict_under`。缓存先放弃引用，在途操作持有的文件和映射随最后一个引用释放。 |
| 格式与适用范围 | `AENVP4K1` 为节点本地、原生字节序的临时内存 upper。已存在的页表按其头部打开。创建时设置 `AENV_RC1_PAGE_CRC=1` 可启用 CRC32C，此后按头部标志校验。默认关闭。对该 upper 发起 durable capture 会返回可恢复错误。 |

## 高密度回放数据

以下是整理前 `2f798a7` 的 release 实测。两组均在同一鲲鹏节点的原生 ext4 NVMe 上运行，cgroup 内存上限 400 GiB。55 条 SWE-bench 轨迹轮询分配，128 路控制面、100 个同时执行的步骤。设备创建或复用时，内存预读设为 16 KiB，Rootfs 设为 4,096 KiB。窗口从首次取得步骤名额至第 25,600 个 `slot_release`，延迟取第 16,001–25,600 步。

| 指标 | 1:8 · 800 × 4 GiB | 1:12 · 1,200 × 4 GiB |
|---|---:|---:|
| 窗口用时 / 超时步数 | 16 分 19 秒 / 0 | 17 分 15 秒 / 0 |
| ext4 净增峰值 / NVMe 实写 | 117.4 / 179.9 GiB | 97.1 / 140.2 GiB |
| 暂停 / 恢复 API P95 | 1.64 / 1.52 秒 | 1.33 / 1.16 秒 |
| 入场后完整一步 P95 | 6.18 秒 | 3.96 秒 |
| 计入步骤名额等待的完整一步 P95 | 44.32 秒 | 61.01 秒 |
| 清场后 server / ublk-daemon 的页表 FD | 0 / 0 | 0 / 0 |

两组在同一步数截点的命令深度不同，高压段命令序号中位数为 27 和 18。按同沙箱、轨迹、命令序号和退出码匹配的 1,185 对中，计入步骤名额等待的一步 P95 为 30.90 → 58.27 秒。另一次 800 台的写端缓存和锁优化前后对照中，8,487 对共同命令的暂停 P95 从 3.39 降至 2.86 秒，恢复为 4.20 → 4.24 秒。该对照使用当时基准程序生成的 800 个步骤名额。

## 复核入口

在 Linux 上，从仓库根目录运行下列测试。`page_upper` 单测覆盖三种页编码、重开、并发逐页 SHA-256、独立进程的 `flock`、整段打洞与复用、路径替换及 FD 释放。

```sh
cargo test --release -p overlaybd --lib page_upper
cargo test --release -p agentenv --lib memory_snapshot
cargo test --release -p agentenv --lib persistence
```
