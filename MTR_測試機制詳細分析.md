# MTR 測試機制詳細分析

## 命令參數解析：`mtr -bzrw -m 50 -c 10 1.1.1.1`

### 參數說明

| 參數 | 完整名稱 | 作用 | 對應代碼位置 |
|------|---------|------|-------------|
| `-b` | `--show-ips` | 同時顯示 IP 地址和主機名 | ui/mtr.c:587-589 |
| `-z` | `--aslookup` | 啟用 AS 號查詢 (等同於 `-y 0`) | ui/mtr.c:628-630 |
| `-r` | `--report` | 報告模式（非交互式） | ui/mtr.c:408-410 |
| `-w` | `--report-wide` | 寬報告模式 | ui/mtr.c:411-414 |
| `-m 50` | `--max-ttl 50` | 最大 TTL（跳數）設為 50 | ui/mtr.c:493-501 |
| `-c 10` | `--report-cycles 10` | 每個 hop 發送 10 次探測 | ui/mtr.c:450-454 |
| `1.1.1.1` | - | 目標主機地址 | - |

### 參數對應的內部變量

```c
// ui/mtr.c:752-890 main() 函數中初始化
struct mtr_ctl ctl;
ctl.show_ips = 1;           // -b 參數
ctl.ipinfo_no = 0;          // -z 參數
ctl.DisplayMode = DisplayReport;  // -r 參數
ctl.reportwide = 1;         // -w 參數
ctl.maxTTL = 50;            // -m 50 參數
ctl.MaxPing = 10;           // -c 10 參數
ctl.Hostname = "1.1.1.1";   // 目標地址
```

---

## MTR 測試流程詳解

### 1. 進程架構

MTR 使用**父子進程分離架構**：

```
┌─────────────────────────────────┐
│  父進程 (mtr)                    │
│  - 用戶界面 (UI)                 │
│  - 統計計算                      │
│  - DNS 解析                      │
│  - 報告生成                      │
└──────────┬──────────────────────┘
           │ 命令管道 (cmdpipe)
           ▼
┌─────────────────────────────────┐
│  子進程 (mtr-packet)             │
│  - 網絡探測                      │
│  - 發送探測包                    │
│  - 接收回覆                      │
│  - 原始套接字操作                │
└─────────────────────────────────┘
```

**代碼位置**：
- 父進程主邏輯：`ui/mtr.c:752-890` (main 函數)
- 進程通信管道：`ui/cmdpipe.c`
- 子進程邏輯：`packet/packet.c`

---

### 2. 探測序列管理

#### 序列號範圍
```c
// ui/net.c:44-45
#define MinSequence 33000
#define MaxSequence 65536
```

每個探測包都有唯一的序列號，用於匹配回覆。

#### 序列號分配流程

```c
// ui/net.c:152-167
static int new_sequence(struct mtr_ctl *ctl, int index)
{
    static int next_sequence = MinSequence;
    int seq;

    seq = next_sequence++;
    if (next_sequence >= MaxSequence) {
        next_sequence = MinSequence;  // 循環使用序列號
    }

    save_sequence(ctl, index, seq);
    return seq;
}
```

#### 序列號存儲結構

```c
// ui/net.c:75-80
struct sequence {
    int index;           // 對應的 hop 索引 (TTL - 1)
    int transit;         // 是否在傳輸中 (1 = 是, 0 = 否)
    int saved_seq;       // 保存的序列號
    struct timeval time; // 發送時間
};
```

---

### 3. 探測發送流程

#### 主循環邏輯

```
主循環 (ui/display.c:display_loop)
  ↓
net_send_batch()  ←─────┐ 循環
  ↓                     │
對當前 TTL 發送探測      │
  ↓                     │
batch_at++            │
  ↓                     │
是否達到目標或最大 TTL？  │
  ├─ 否 ────────────────┘
  └─ 是
      ↓
    重置 batch_at = fstTTL - 1
      ↓
    numhosts = 實際跳數
```

**代碼位置**：`ui/net.c:555-629` (net_send_batch 函數)

#### 批次發送邏輯

```c
// ui/net.c:555-629 關鍵部分
int net_send_batch(struct mtr_ctl *ctl)
{
    // batch_at 從 fstTTL-1 開始，逐漸增加
    net_send_query(ctl, batch_at, abs(packetsize));

    // 檢查是否達到目標
    for (i = ctl->fstTTL - 1; i < batch_at; i++) {
        if (host_addr_cmp(i, remoteaddress, ctl->af) == 0 &&
            ctl->dueTTL <= (i + 1)) {
            restart = 1;
            numhosts = i - ctl->fstTTL + 2;
            break;
        }
    }

    // 達到目標或最大 TTL，重新開始
    if (restart) {
        batch_at = ctl->fstTTL - 1;
        return 1;
    }

    batch_at++;
    return 0;
}
```

#### 單個探測發送

```c
// ui/net.c:170-181
static void net_send_query(struct mtr_ctl *ctl, int index, int packet_size)
{
    int seq = new_sequence(ctl, index);  // 分配新序列號
    int time_to_live = index + 1;        // TTL = hop 索引 + 1

    // 發送命令到子進程
    send_probe_command(ctl, &packet_command_pipe,
                       remoteaddress,  // 目標地址
                       sourceaddress,  // 源地址
                       packet_size,    // 包大小
                       seq,            // 序列號
                       time_to_live);  // TTL 值
}
```

---

### 4. 探測包構造

#### ICMP Echo Request 包結構

```c
// packet/construct_unix.c:91-112
static int construct_icmp4_packet(...)
{
    struct ICMPHeader *icmp;
    icmp = (struct ICMPHeader *) packet_buffer;

    memset(icmp, 0, sizeof(struct ICMPHeader));

    icmp->type = ICMP_ECHO;              // 類型 8 (Echo Request)
    icmp->id = htons(getpid());          // 使用進程 ID 作為識別
    icmp->sequence = htons(probe->sequence);  // 序列號
    icmp->checksum = htons(compute_checksum(icmp, packet_size));

    return 0;
}
```

#### IP 層設置

```c
// 在 packet/probe_unix.c 中設置 IP TTL
setsockopt(socket, IPPROTO_IP, IP_TTL, &time_to_live, sizeof(time_to_live));
```

---

### 5. 回覆接收與處理

#### 回覆類型識別

MTR 可以接收三種 ICMP 回覆：

| ICMP 類型 | 值 | 含義 | 處理方式 |
|----------|---|------|---------|
| **Time Exceeded** | 11 | TTL 超時 | 記錄中間路由器地址 |
| **Echo Reply** | 0 | 成功到達目標 | 記錄目標地址 |
| **Destination Unreachable** | 3 | 目的地不可達 | 記錄錯誤 |

**代碼位置**：`packet/probe.c:264-272`

```c
// packet/probe.c:264-272
void respond_to_probe(...)
{
    if (icmp_type == ICMP_TIME_EXCEEDED) {
        result = "ttl-expired";  // 中間路由器
    } else if (icmp_type == ICMP_DEST_UNREACH) {
        result = "no-route-host";  // 不可達
    } else {
        assert(icmp_type == ICMP_ECHOREPLY);
        result = "reply";  // 目標主機
    }
    // ...
}
```

#### 處理探測回覆

```c
// ui/net.c:212-331 (簡化版)
static void net_process_ping(struct mtr_ctl *ctl,
                              int seq,           // 序列號
                              int err,           // 錯誤碼
                              struct mplslen *mpls,  // MPLS 標籤
                              ip_t *addr,        // 回覆地址
                              int totusec)       // RTT (微秒)
{
    int index = mark_sequence_complete(seq);  // 標記序列完成
    if (index < 0) return;  // 無效序列號

    struct nethost *nh = &host[index];
    nh->err = err;

    // 檢查是否是新的地址（多路徑檢測）
    if (addrcmp(&nh->addr, &addrcopy, ctl->af) != 0) {
        for (i = 0; i < MAX_PATH; i++) {
            if (addrcmp(&nh->addrs[i], &addrcopy, ctl->af) == 0) {
                found = 1;  // 已存在
                break;
            }
            if (addrcmp(&nh->addrs[i], &ctl->unspec_addr, ctl->af) == 0) {
                break;  // 找到空位
            }
        }

        // 保存新地址到多路徑數組
        if (found == 0 && i < MAX_PATH) {
            memcpy(&nh->addrs[i], &addrcopy, ...);
            nh->mplss[i] = *mpls;
        }
    }

    // 更新統計信息
    nh->jitter = totusec - nh->last;  // 計算抖動
    nh->last = totusec;
    nh->returned++;  // 增加收到的包計數

    // 更新 Best/Worst/Avg
    if (totusec < nh->best) nh->best = totusec;
    if (totusec > nh->worst) nh->worst = totusec;

    // 增量平均算法
    oldavg = nh->avg;
    nh->avg += (totusec - oldavg + .0) / nh->returned;

    // 標準差計算（使用 sum of squared differences）
    nh->ssd += (totusec - oldavg + .0) * (totusec - nh->avg);

    // 幾何平均
    nh->gmean = pow((double)nh->gmean, (nh->returned - 1.0)/nh->returned)
                * pow((double)totusec, 1.0/nh->returned);
}
```

---

### 6. 統計數據結構

```c
// ui/net.c:49-72
struct nethost {
    ip_t addr;                  // 最新響應的地址
    ip_t addrs[MAX_PATH];       // 多路徑地址列表
    int err;                    // 錯誤碼
    int xmit;                   // 已發送的包數
    int returned;               // 已返回的包數
    int sent;                   // 是否已發送
    int up;                     // 是否可達
    long long ssd;              // 平方差之和（用於標準差計算）
    int last;                   // 最近一次 RTT
    int best;                   // 最佳 RTT
    int worst;                  // 最差 RTT
    int avg;                    // 平均 RTT
    int gmean;                  // 幾何平均 RTT
    int jitter;                 // 當前抖動
    int javg;                   // 平均抖動
    int jworst;                 // 最大抖動
    int jinta;                  // RFC1889 Interarrival Jitter
    int transit;                // 是否在傳輸中
    int saved[SAVED_PINGS];     // 保存的 ping 結果
    int saved_seq_offset;       // 保存的序列偏移
    struct mplslen mpls;        // MPLS 標籤
    struct mplslen mplss[MAX_PATH];  // 多路徑 MPLS 標籤
};
```

---

## Report 生成機制

### 1. Report 格式

執行 `mtr -bzrw -m 50 -c 10 1.1.1.1` 會生成類似以下的報告：

```
Start: 2025-11-12T10:30:00+0000
HOST: hostname                      Loss%   Snt   Last   Avg  Best  Wrst StDev
  1.|-- 192.168.1.1                  0.0%    10    1.2   1.3   1.1   1.5   0.1
  2.|-- 10.0.0.1                     0.0%    10    5.4   5.2   4.8   5.9   0.3
  3.|-- ???                         100.0%   10    0.0   0.0   0.0   0.0   0.0
  4.|-- 172.16.1.1                   10.0%   10   12.3  12.5  11.8  13.2   0.5
      `-- 172.16.1.2                          (多路徑)
  5.|-- 1.1.1.1                       0.0%   10   15.2  15.0  14.5  15.8   0.4
```

### 2. Report 生成流程

**代碼位置**：`ui/report.c:90-275` (report_close 函數)

```c
// ui/report.c:90-275 (簡化版)
void report_close(struct mtr_ctl *ctl)
{
    // 1. 打印表頭
    printf("HOST: %-33s", ctl->LocalHostname);
    for (i = 0; i < MAXFLD; i++) {
        j = ctl->fld_index[ctl->fld_active[i]];
        if (j < 0) continue;
        printf("%s", data_fields[j].title);  // Loss%, Snt, Last, Avg...
    }
    printf("\n");

    // 2. 遍歷每個 hop
    max = net_max(ctl);  // 獲取最大 hop 數
    at = net_min(ctl);   // 獲取最小 hop 數（fstTTL - 1）

    for (; at < max; at++) {
        addr = net_addr(at);  // 獲取主要地址
        mpls = net_mpls(at);  // 獲取 MPLS 標籤

        // 3. 格式化主機名或 IP
        snprint_addr(ctl, name, sizeof(name), addr);

        // 4. 打印 hop 編號和地址
        printf(" %2d.|-- %-33s", at + 1, name);

        // 5. 打印統計字段
        for (i = 0; i < MAXFLD; i++) {
            j = ctl->fld_index[ctl->fld_active[i]];
            if (j < 0) continue;

            // 調用對應的統計函數（如 net_loss, net_avg 等）
            printf(data_fields[j].format,
                   data_fields[j].net_xxx(at) / 1000.0);
        }
        printf("\n");

        // 6. 打印多路徑地址
        for (z = 0; z < ctl->maxDisplayPath; z++) {
            addr2 = net_addrs(at, z);  // 獲取額外的地址
            if (是否為未指定地址) break;
            if (與主地址相同) continue;
            if (與之前的地址重複) continue;

            // 打印額外的路徑
            snprint_addr(ctl, name, sizeof(name), addr2);
            printf("     `-- %s\n", name);
        }
    }
}
```

### 3. 字段定義與統計函數

**代碼位置**：`ui/mtr.c:68-86`

```c
// ui/mtr.c:68-86
const struct fields data_fields[MAXFLD] = {
    // key, Remark,              Header,  Format,    Width, CallBackFunc
    {' ',  "<sp>: Space",        " ",     " ",       1,     &net_drop},
    {'L',  "L: Loss Ratio",      "Loss%", " %4.1f%%",6,     &net_loss},
    {'D',  "D: Dropped Packets", "Drop",  " %4d",    5,     &net_drop},
    {'R',  "R: Received Packets","Rcv",   " %5d",    6,     &net_returned},
    {'S',  "S: Sent Packets",    "Snt",   " %5d",    6,     &net_xmit},
    {'N',  "N: Newest RTT(ms)",  "Last",  " %5.1f",  6,     &net_last},
    {'B',  "B: Min/Best RTT(ms)","Best",  " %5.1f",  6,     &net_best},
    {'A',  "A: Average RTT(ms)", "Avg",   " %5.1f",  6,     &net_avg},
    {'W',  "W: Max/Worst RTT(ms)","Wrst", " %5.1f",  6,     &net_worst},
    {'V',  "V: Standard Deviation","StDev"," %5.1f", 6,     &net_stdev},
    {'G',  "G: Geometric Mean",  "Gmean", " %5.1f",  6,     &net_gmean},
    {'J',  "J: Current Jitter",  "Jttr",  " %4.1f",  5,     &net_jitter},
    {'M',  "M: Jitter Mean/Avg.","Javg",  " %4.1f",  5,     &net_javg},
    {'X',  "X: Worst Jitter",    "Jmax",  " %4.1f",  5,     &net_jworst},
    {'I',  "I: Interarrival Jitter","Jint"," %4.1f", 5,     &net_jinta},
};
```

### 4. 統計計算函數

#### 丟包率計算
```c
// ui/net.c:380-391
int net_loss(int at)
{
    if ((host[at].xmit - host[at].transit) == 0) {
        return 0;
    }

    // 返回值 * 1000，所以輸出時需要除以 1000
    return 1000 * (100 - (100.0 * host[at].returned /
                          (host[at].xmit - host[at].transit)));
}
```

#### 標準差計算
```c
// ui/net.c:436-444
int net_stdev(int at)
{
    if (host[at].returned > 1) {
        // 標準差 = sqrt(平方差之和 / (樣本數 - 1))
        return (sqrt(host[at].ssd / (host[at].returned - 1.0)));
    } else {
        return (0);
    }
}
```

---

## 為什麼有些 hop 顯示 "???"

### 原因分析

**代碼位置**：`ui/report.c:58-76` (snprint_addr 函數)

```c
// ui/report.c:58-76
static size_t snprint_addr(struct mtr_ctl *ctl, char *dst,
                           size_t dst_len, ip_t *addr)
{
    // 檢查地址是否為未指定地址 (unspec_addr)
    if (addrcmp((void *)addr, (void *)&ctl->unspec_addr, ctl->af)) {
        // 地址有效，嘗試 DNS 解析
        struct hostent *host = ctl->dns ? addr2host((void *)addr, ctl->af) : NULL;

        if (!host)
            return snprintf(dst, dst_len, "%s", strlongip(ctl->af, addr));
        else if (ctl->dns && ctl->show_ips)
            return snprintf(dst, dst_len, "%s (%s)",
                          host->h_name, strlongip(ctl->af, addr));
        else
            return snprintf(dst, dst_len, "%s", host->h_name);
    } else {
        // 地址為未指定地址，返回 "???"
        return snprintf(dst, dst_len, "%s", "???");
    }
}
```

### 何時地址為未指定？

在 `ui/net.c:243-252` 中的 `net_process_ping` 函數中，只有當收到回覆時才會設置地址：

```c
// 初始狀態，所有 host[].addr 都是 unspec_addr (全零)
// 只有收到回覆時才會更新：
memcpy(&nh->addr, addrcopy, sockaddr_addr_size(sourcesockaddr));
```

### 顯示 "???" 的情況

1. **該 hop 從未響應**
   - 該路由器配置了 ICMP 速率限制
   - 該路由器不回覆 ICMP Time Exceeded 消息
   - 防火牆過濾了 ICMP 消息

2. **100% 丟包**
   - 發送了 10 次探測（`-c 10`），但一次都沒收到回覆
   - `host[at].returned == 0`
   - `host[at].addr` 仍然是 `unspec_addr`

3. **中間路由器策略**
   - 某些運營商的核心路由器配置為不響應 ICMP
   - 安全策略禁止 ICMP 回覆

### 驗證方式

可以在代碼中確認：

```c
// ui/net.c:482-500
int net_max(struct mtr_ctl *ctl)
{
    int at;
    int max = 0;

    for (at = 0; at < ctl->maxTTL; at++) {
        if (host_addr_cmp(at, remoteaddress, ctl->af) == 0) {
            return at + 1;  // 達到目標
        } else if (host[at].err != 0) {
            return at + 1;  // 遇到錯誤
        } else if (host_addr_cmp(at, &ctl->unspec_addr, ctl->af) != 0) {
            max = at + 2;  // 該 hop 有回覆
        }
        // 如果 addr == unspec_addr，不會更新 max
    }

    if (max > ctl->maxTTL)
        max = ctl->maxTTL;
    return max;
}
```

---

## 為什麼有些 hop 有多個 IP

### 原因分析

當同一個 TTL 收到來自**不同 IP 地址**的回覆時，MTR 會記錄所有這些地址。

**代碼位置**：`ui/net.c:243-260`

```c
// ui/net.c:243-260 (簡化版)
static void net_process_ping(...)
{
    index = mark_sequence_complete(seq);
    if (index < 0) return;

    struct nethost *nh = &host[index];

    // 檢查新地址是否與當前主地址不同
    if (addrcmp(&nh->addr, &addrcopy, ctl->af) != 0) {
        // 搜索多路徑數組
        for (i = 0; i < MAX_PATH; i++) {
            // 檢查是否已存在
            if (addrcmp(&nh->addrs[i], &addrcopy, ctl->af) == 0) {
                found = 1;
                break;
            }
            // 找到第一個空位
            if (addrcmp(&nh->addrs[i], &ctl->unspec_addr, ctl->af) == 0) {
                break;
            }
        }

        // 如果是新地址且有空間，保存它
        if (found == 0 && i < MAX_PATH) {
            memcpy(&nh->addrs[i], &addrcopy,
                   sockaddr_addr_size(sourcesockaddr));
            nh->mplss[i] = *mpls;  // 保存對應的 MPLS 標籤
            display_rawhost(ctl, index, &nh->addrs[i], mpls);
        }
    }
}
```

### 多路徑數組定義

```c
// ui/net.c:49-72
struct nethost {
    ip_t addr;                  // 最新的回覆地址
    ip_t addrs[MAX_PATH];       // 多路徑數組，MAX_PATH = 8
    // ...
    struct mplslen mpls;        // 主地址的 MPLS 標籤
    struct mplslen mplss[MAX_PATH];  // 多路徑的 MPLS 標籤
};
```

```c
// ui/mtr.h
#define MAX_PATH 8  // 最多記錄 8 個不同的路徑
```

### 實際場景

#### 場景 1：ECMP (Equal-Cost Multi-Path) 負載均衡

```
發送探測：
  TTL=4, seq=33001 → 回覆來自 172.16.1.1
  TTL=4, seq=33002 → 回覆來自 172.16.1.2
  TTL=4, seq=33003 → 回覆來自 172.16.1.1
  TTL=4, seq=33004 → 回覆來自 172.16.1.3
  ...

結果顯示：
  4.|-- 172.16.1.1   (最新回覆)
      `-- 172.16.1.2   (曾經回覆)
      `-- 172.16.1.3   (曾經回覆)
```

**為什麼會這樣？**

1. **路由器配置了 ECMP**
   - 運營商為了負載均衡，在同一跳配置多條等價路徑
   - 根據五元組（源IP、目標IP、源端口、目標端口、協議）進行哈希
   - 不同的探測包可能被分配到不同的路徑

2. **哈希算法差異**
   ```
   探測包 A: hash(src_ip, dst_ip, src_port_1, dst_port, proto) % 3 = 0 → 路徑 1
   探測包 B: hash(src_ip, dst_ip, src_port_2, dst_port, proto) % 3 = 1 → 路徑 2
   探測包 C: hash(src_ip, dst_ip, src_port_3, dst_port, proto) % 3 = 2 → 路徑 3
   ```

3. **MTR 的序列號變化**
   - 每個探測包使用不同的序列號（`ui/net.c:152-167`）
   - 序列號被編碼到端口號或 ICMP 序列字段
   - 導致哈希結果不同，走不同路徑

#### 場景 2：路由變化

```
時間軸：
  0-3秒：  路由配置為 A.A.A.A
  4-7秒：  路由變更為 B.B.B.B (路由更新)
  8-10秒： 路由恢復為 A.A.A.A

MTR 記錄：
  4.|-- A.A.A.A   (當前地址)
      `-- B.B.B.B   (曾經出現)
```

#### 場景 3：Per-Packet Load Balancing

某些路由器配置了逐包負載均衡（而非逐流）：

```
每個包都可能選擇不同路徑：
  Packet 1 (TTL=4) → Router A → 回覆 1.1.1.1
  Packet 2 (TTL=4) → Router B → 回覆 2.2.2.2
  Packet 3 (TTL=4) → Router C → 回覆 3.3.3.3
  Packet 4 (TTL=4) → Router A → 回覆 1.1.1.1
  ...

結果：
  4.|-- 1.1.1.1
      `-- 2.2.2.2
      `-- 3.3.3.3
```

### Report 中的多路徑顯示

**代碼位置**：`ui/report.c:185-256`

```c
// ui/report.c:185-256 (簡化版)
for (z = 0; z < ctl->maxDisplayPath; z++) {  // maxDisplayPath = 8 (默認)
    addr2 = net_addrs(at, z);  // 獲取第 z 個地址

    // 檢查是否為未指定地址（數組結束）
    if ((addrcmp((void *)&ctl->unspec_addr, (void *)addr2, ctl->af)) == 0) {
        break;
    }

    // 跳過主地址（已經顯示過）
    if ((addrcmp((void *)addr, (void *)addr2, ctl->af)) == 0) {
        continue;
    }

    // 檢查是否與之前的地址重複
    for (w = 0; w < z; w++) {
        if ((addrcmp((void *)addr2, (void *)net_addrs(at, w), ctl->af)) == 0) {
            found = 1;
            break;
        }
    }

    // 如果不重複，打印該地址
    if (!found) {
        snprint_addr(ctl, name, sizeof(name), addr2);
        printf("     `-- %s\n", name);  // 縮進顯示
    }
}
```

### 控制多路徑顯示數量

可以使用 `-E` 參數：

```bash
mtr -E 3 -bzrw -m 50 -c 10 1.1.1.1  # 最多顯示 3 條路徑
```

**對應代碼**：`ui/mtr.c:518-523`

```c
case 'E':
    ctl->maxDisplayPath = strtoint_or_err(optarg, "invalid argument");
    if (ctl->maxDisplayPath > MAX_PATH) {
        ctl->maxDisplayPath = MAX_PATH;  // 最大 8
    }
    break;
```

---

## 完整測試流程時間線示例

假設執行 `mtr -bzrw -m 50 -c 10 1.1.1.1`，目標經過 5 跳到達：

```
時間線：

T=0.0s:  啟動 MTR
         - 解析參數
         - 啟動子進程 mtr-packet
         - 解析目標地址 1.1.1.1

T=0.1s:  開始第一輪探測（batch_at = 0, TTL = 1）
         - 發送 seq=33000, TTL=1 → 收到 192.168.1.1 回覆（ICMP Time Exceeded）
         - host[0].addr = 192.168.1.1

T=0.2s:  繼續探測（batch_at = 1, TTL = 2）
         - 發送 seq=33001, TTL=2 → 收到 10.0.0.1 回覆

T=0.3s:  繼續探測（batch_at = 2, TTL = 3）
         - 發送 seq=33002, TTL=3 → 無回覆（超時）
         - host[2].addr = unspec_addr (保持未指定)

T=0.4s:  繼續探測（batch_at = 3, TTL = 4）
         - 發送 seq=33003, TTL=4 → 收到 172.16.1.1 回覆

T=0.5s:  繼續探測（batch_at = 4, TTL = 5）
         - 發送 seq=33004, TTL=5 → 收到 1.1.1.1 回覆（ICMP Echo Reply）
         - 檢測到達目標！
         - 設置 numhosts = 5
         - 重置 batch_at = 0

T=0.6s:  第二輪探測開始（batch_at = 0, TTL = 1）
         - 發送 seq=33005, TTL=1 → 收到 192.168.1.1 回覆
         - 更新 host[0] 統計：returned++, 計算新的 avg/best/worst

T=0.7s:  第二輪（batch_at = 1, TTL = 2）
         - 發送 seq=33006, TTL=2 → 收到 10.0.0.1 回覆

T=0.8s:  第二輪（batch_at = 2, TTL = 3）
         - 發送 seq=33007, TTL=3 → 無回覆

T=0.9s:  第二輪（batch_at = 3, TTL = 4）
         - 發送 seq=33008, TTL=4 → 收到 172.16.1.2 回覆（不同IP！）
         - 檢測到多路徑！
         - host[3].addr = 172.16.1.1（之前的）
         - host[3].addrs[0] = 172.16.1.1
         - host[3].addrs[1] = 172.16.1.2（新增）

T=1.0s:  第二輪（batch_at = 4, TTL = 5）
         - 發送 seq=33009, TTL=5 → 收到 1.1.1.1 回覆
         - 重置 batch_at = 0

... 繼續 8 輪 ...

T=5.0s:  第 10 輪完成
         - 所有統計數據收集完畢
         - 調用 report_close() 生成報告

最終 Report：
START: 2025-11-12T10:30:00+0000
HOST: hostname                Loss%   Snt   Last   Avg  Best  Wrst StDev
  1.|-- 192.168.1.1            0.0%    10    1.2   1.3   1.1   1.5   0.1
  2.|-- 10.0.0.1               0.0%    10    5.4   5.2   4.8   5.9   0.3
  3.|-- ???                  100.0%    10    0.0   0.0   0.0   0.0   0.0
  4.|-- 172.16.1.1            10.0%    10   12.3  12.5  11.8  13.2   0.5
      `-- 172.16.1.2
  5.|-- 1.1.1.1                0.0%    10   15.2  15.0  14.5  15.8   0.4
```

---

## 關鍵代碼文件索引

| 功能 | 文件路徑 | 關鍵函數/行號 |
|------|---------|-------------|
| 主程序入口 | `ui/mtr.c` | main():752-890 |
| 參數解析 | `ui/mtr.c` | parse_arg():288-680 |
| 字段定義 | `ui/mtr.c` | data_fields:68-86 |
| 網絡主邏輯 | `ui/net.c` | - |
| 批次發送 | `ui/net.c` | net_send_batch():555-629 |
| 單個探測發送 | `ui/net.c` | net_send_query():170-181 |
| 序列號管理 | `ui/net.c` | new_sequence():152-167 |
| 處理回覆 | `ui/net.c` | net_process_ping():212-331 |
| 多路徑檢測 | `ui/net.c` | net_process_ping():243-260 |
| 統計計算 | `ui/net.c` | net_loss():380-391<br>net_stdev():436-444 |
| 報告生成 | `ui/report.c` | report_close():90-275 |
| 地址格式化 | `ui/report.c` | snprint_addr():58-76 |
| 多路徑顯示 | `ui/report.c` | report_close():185-256 |
| 探測包構造 | `packet/construct_unix.c` | construct_icmp4_packet():91-112 |
| 探測分配 | `packet/probe.c` | alloc_probe():131-157 |
| 回覆響應 | `packet/probe.c` | respond_to_probe():248-300 |

---

## 總結

### MTR 測試機制核心要點

1. **雙進程架構**：父進程處理 UI 和統計，子進程處理網絡探測
2. **TTL 遞增**：從 1 開始逐跳探測，直到達到目標或最大 TTL
3. **序列號追蹤**：使用 33000-65535 範圍的序列號匹配回覆
4. **統計計算**：實時計算 RTT、丟包率、抖動、標準差等指標

### "???" 顯示原因

- 該 hop 的 `host[].addr` 仍為 `unspec_addr`（未指定地址）
- 原因：100% 丟包，從未收到該跳的回覆
- 常見於：ICMP 速率限制、防火牆過濾、路由器策略

### 多個 IP 顯示原因

- 同一 TTL 收到來自不同 IP 的回覆
- 原因：
  - **ECMP 負載均衡**：根據哈希選擇不同路徑
  - **路由變化**：探測期間路由配置改變
  - **Per-Packet 負載均衡**：每個包選擇不同路徑
- MTR 記錄最多 8 條路徑（MAX_PATH）

### 命令參數效果

- `-c 10`：每個 hop 發送 10 次探測，統計更準確
- `-m 50`：最大探測 50 跳
- `-r`：報告模式，運行結束後輸出結果
- `-w`：寬報告，顯示多路徑
- `-b`：同時顯示 IP 和主機名
- `-z`：顯示 AS 號（需要 DNS 查詢）

---

## 實驗建議

### 驗證 "???" 現象

```bash
# 使用 -n 禁用 DNS，避免解析延遲干擾
mtr -n -c 5 -r 8.8.8.8

# 對比啟用 DNS 的結果
mtr -c 5 -r 8.8.8.8
```

### 觀察多路徑

```bash
# 增加探測次數，更容易觀察到 ECMP
mtr -bzrw -c 50 -m 30 1.1.1.1

# 限制顯示路徑數
mtr -bzrw -E 3 -c 50 1.1.1.1
```

### 實時監控模式

```bash
# 使用 curses 交互界面，實時觀察
mtr -bz 1.1.1.1

# 鍵盤快捷鍵：
# d: 切換顯示模式
# n: 切換 DNS 解析
# p: 暫停/恢復
# q: 退出
```
