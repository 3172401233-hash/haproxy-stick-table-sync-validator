# HAProxy Stick Table Sync Validator

面向 HAProxy 多节点 stick table 同步事故的**确定性离线验证器与安全参考状态机**。它在进程内复现
后端健康抖动、server ID/实例代次复用、cookie key 轮换、table epoch 清空、源地址复用、旧 peer
重放、延迟批次、分区恢复和跨站点故障切换，并用同一组逻辑时钟比较安全平面与朴素 last-write-wins
负面对照。

本项目不启动真实 HAProxy、不发送网络报文、不依赖第三方 Python 包；所有时间均为事件携带的逻辑
毫秒。它既是事故回归测试，也是 stick entry / sync batch / waiting connection / server map / table
snapshot 的有界内存协议参考实现，还附带一份可被审计的 HAProxy 硬化配置。

## 一分钟运行

要求 Python 3.10+（开发环境为 Python 3.14.4），仅使用标准库：

```bash
./run_checks.sh
```

该脚本依次执行编译、26 个 unittest、五类存储压力、完整验收和 demo 冒烟。也可以分步运行：

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 -m haproxy_stick_table_sync_validator pressure
python3 -m haproxy_stick_table_sync_validator acceptance \
  --output artifacts/acceptance-report.json \
  --load 12000 --seeds 82300
python3 -m haproxy_stick_table_sync_validator demo --load 2000
python3 -m haproxy_stick_table_sync_validator check-slo \
  --input examples/slo-measurement.json
```

最近一次 `./run_checks.sh` 的确定性结果：

- `26/26` 个 unittest 通过。
- 完整验收 `13/13` 个门禁通过，总体状态 `PASS`。
- 12,014 个 persistence 请求中 sticky hit 为 `11,767`，命中率 `0.979441`，高于 `0.85`。
- 已下线/非接纳后端的粘性命中数为 `0`；安全不变量违规数为 `0`。
- 客户端重绑和 table reset 传播的最大逻辑时延为 `400 ms`，低于 `3000 ms` 上限。
- 三个节点、两张表的最终 table epoch 均为 `200`；1120ms 的权威快照对账后，Alice、Carol、Dave
  等关键客户端在所有节点收敛到同一个有效绑定。
- 压力测试中 stick entry、server map、waiting connection 硬上限分别在 64/8/32 条处抛
  `CapacityExceeded`；sync batch 与 table snapshot 的 LRU 上限分别保持 16/4 条并记录淘汰。
- 朴素负面对照在 12,011 个请求中产生 `1,438` 次离线后端粘性命中，并稳定检出全部 7 类病理。
- 附带 `configs/haproxy-stick-table-safe.cfg` 通过 14/14 项配置审计。

这些命中率和时延来自确定性状态机与流量模型，用于回归协议语义和门禁；它们不替代真实 HAProxy、
网络和硬件压测。生产测量可填入 `examples/slo-measurement.json`，再用 `check-slo` 判定。

## 题面故障与防护映射

| 题面故障 | 安全参考实现的防护 | 关键拒绝/计数 |
| --- | --- | --- |
| 旧 peer 恢复后注入已过期 entry | entry 带 `expires_at`、`incarnation` 和 tombstone；提交前检查 TTL 与删除代次 | `PERSISTENCE_ENTRY_EXPIRED`、`RESURRECTED_DELETED_ENTRY` |
| 已删除 persistence entry 被旧批次复活 | 删除产生按 key+incarnation 索引的 tombstone；旧 incarnation 的批次不能覆盖新代次 | `RESURRECTED_DELETED_ENTRY`、`STALE_ENTRY_INCARNATION` |
| 新用户复用源地址继承上一用户 stick key | 地址租约带 `allocation_epoch`；entry 绑定 `address_epoch` 与稳定 `client_identity_id`；地址重分配后旧绑定失效 | `SOURCE_ADDRESS_EPOCH_MISMATCH`、`CLIENT_IDENTITY_CONFLICT` |
| cookie persistence key 轮换 | 每个 cookie key 是独立 persistence key；旧 cookie 进入 tombstone，新 cookie 重新建立身份绑定 | `RESURRECTED_DELETED_ENTRY` |
| server ID 被新实例复用 | server map 的键是 `backend/server_id`，当前值含不可变 `generation`；旧健康/同步记录的 generation 较低时整体拒绝 | `SERVER_IDENTITY_GENERATION_REUSED`、`STALE_HEALTH_SERVER_GENERATION` |
| 延迟健康批次覆盖新健康状态 | 健康更新按 `(server_generation, health_epoch, observed_at)` 单调校验；事务批次预校验失败则不提交 | `STALE_HEALTH_SERVER_GENERATION`、`STALE_HEALTH_EPOCH` |
| 一个节点清空 table，其他节点仍引导旧连接 | clear 生成单调 `table_epoch=200` 和 `clear_before_ms` RESET 批次；所有副本应用 reset watermark | `STALE_TABLE_EPOCH`、`RESET_APPLIED` |
| 旧 epoch 快照/批次延迟到达 | 接收方比较 replica epoch 与 reset watermark；清空前的旧条目拒绝，清空后新产生的条目可规范化到新 epoch | `STALE_TABLE_EPOCH` |
| 分区恢复后两端暂时不一致 | 延迟批次按 source sequence 检查；恢复后由权威 `TableSnapshot` 做 CAS 对账，高 incarnation 绑定替换分叉 | `STALE_BATCH_SEQUENCE`、`authoritative_reconcile_snapshot` |
| 跨站点切换导致同一客户端在两个后端间反复粘滞 | 每个 persistence key 在集群逻辑层只允许一个身份/后端代次元组；对账后审计跨副本绑定集合和收敛后 trace | `MULTIPLE_IDENTITIES_FOR_PERSISTENCE_KEY`、收敛后双后端计数 |
| 后端下线后仍获得新粘性请求 | 路由只选择 `health=UP` 且 `drain_epoch=0` 的 server；失效 sticky 立即触发重绑并发布新绑定 | `BACKEND_NOT_ADMITTING`、`NO_HEALTHY_BACKEND` |
| 切换等待无界、内存持续增长 | waiting connection、stick entry、batch receipt、server map、snapshot 均为 `BoundedMap`；安全关键存储默认 fail-closed | `CAPACITY_EXCEEDED` |
| 事故影响其他后端/客户端 | 流量按 `table_id`、`backend_id`、client 和 node 隔离；240 个基线客户端全程验证未受影响流量 | `unaffected_baseline_traffic_success` |

## 核心身份模型

原始 key（源 IP 或 cookie 值）只是查找键，不是完整身份。安全平面要求一个有效 persistence key
在同一收敛时刻只对应一个绑定元组：

```text
PersistenceBinding = (
    table_id,
    key,
    client_identity_id,
    source_address,
    address_epoch,
    backend_id,
    server_id,
    server_generation,
    backend_generation,
    table_epoch,
    incarnation,
    version,
)
```

其中：

- `server_id` 是 HAProxy 配置中的稳定槽位；`server_generation` 标识该槽位后的真实实例代次。
  相同 `server_id` 加不同 `generation` 表示新实例，不能被旧同步记录当作同一健康对象。
- `address_epoch` 标识源地址租约代次。DHCP/地址池回收后，即使 IP 数值相同，也不能继承上一用户的
  source-IP stick entry。
- `table_epoch` 是 table clear/重置栅栏；`clear_before_ms` 区分“清空前的旧条目”和“分区期间
  新节点产生的后清空条目”。
- `incarnation/version` 是同一逻辑 key 上的 CAS 代次。删除、过期、地址复用或后端代次变化都会
  推进 incarnation；旧批次不能覆盖新绑定。
- cookie key 与 source IP key 可以属于不同 table；canonical 场景同时建模
  `payments-cookie` 和 `payments-src`。

## Canonical 时间线

所有时间单位为毫秒，seed `82300`：

| 时间 | 事件 | 安全平面行为 |
| ---: | --- | --- |
| 0 | 三节点、两表、三个 server 和 240 个基线客户端初始化 | 所有副本具有 epoch 100 和有效基线绑定 |
| 100 | Alice 用旧 cookie 访问 `s1-gen1` | 正常 sticky hit |
| 200 | 健康检查发现 `s1-gen1` DOWN，`health_epoch=7` | 健康批次在分区前传播到 beta/gamma |
| 250 | alpha/beta/gamma 之间 peer 同步分区到 1050 | 本地数据面继续服务，跨节点批次进入延迟重试 |
| 300 | Alice 旧 cookie 请求到达 alpha | 旧绑定目标非接纳，100ms 内重绑到健康 `s2` |
| 400 | Alice 重复请求 | 命中新的 `s2` 绑定 |
| 550 | Alice cookie 从 v1 轮换到 v2 | 新 key 无旧绑定，建立到 `s2` 的新 persistence entry |
| 600 | `s1` 槽位被新实例复用为 `generation=2`，健康 UP | server map 保留代次栅栏 |
| 650 | `203.0.113.10` 从 Bob 租约回收并分配给 Carol | `address_epoch` 从 1 增至 2 |
| 700 | alpha 清空 cookie/source 两表，epoch 升至 200 | RESET 批次和 tombstone 进入同步重试 |
| 750 | Alice v2 请求 alpha | clear 后重绑 `s2`，新 incarnation/version 携带 epoch 200 |
| 800 | Carol 从 beta 用复用源地址请求 | 旧 Bob 条目同时过期且 address epoch 不匹配；Carol 重绑 `s3` |
| 800 | 写入一个 1200ms 过期的短 TTL 条目 | 用于验证过期删除批次传播 |
| 850 | Dave 请求复用 `s1` ID 的新实例 | 安全路由到 `s1-gen2`，后续命中新代次 |
| 900 | 旧 peer gamma 向 beta 发送旧 snapshot | 过期 source 条目和 `s1-gen1` cookie 条目被整批拒绝 |
| 950 | Carol 重复请求 beta | 稳定命中 Carol 自己的 `s3` 绑定 |
| 1000 | Alice v2 跨站点请求到达仍处于旧 epoch 的 beta | beta 本地形成临时 `s3` 分叉绑定 |
| 1050 | 分区恢复 | 延迟投递按目标节点分区状态重试 |
| 1100 | 延迟 RESET/UPSERT/健康批次集中到达 | 旧 sequence 和旧代次记录被拒；reset 应用到所有副本并迁移后清空条目 |
| 1120 | alpha 发布权威 snapshot 对账 beta/gamma | 高 incarnation 的 Alice→`s2` 绑定替换 beta 的临时分叉；Carol 绑定集群收敛 |
| 1200 | 短 TTL 条目过期并发布 DELETE 批次 | alpha/beta/gamma 均删除对应 incarnation |
| 1300 | gamma 重放旧健康和旧 stick 批次 | 分别被 server generation、tombstone/epoch 栅栏拒绝 |
| 1400–1700 | Alice 在 beta/gamma、Carol 在 alpha、Dave 在 alpha 重复请求 | 全部命中收敛后的唯一健康后端/代次 |
| 1800 | 过期 key 在 beta 再次请求 | 删除已传播；客户端建立新绑定，不复活旧条目 |

安全结果中的关键 SLO：

- `rebind_latency_ms=400`（取客户端重绑样本与 reset 传播的最大值），阈值 `3000`。
- `persistence_hit_ratio=0.979441`，阈值 `0.85`。
- `offline_backend_sticky_hits=0`，阈值 `0`。
- `persistent_dual_backend_count=0`。
- `invariant_violations=0`。
- 基线未受影响请求成功率 `1.0`。

## 事务同步与内存上限

`SyncBatch` 包含 `batch_id`、`table_id`、`source_node`、`sequence`、`kind`
（`UPSERT/DELETE/RESET/SNAPSHOT/HEALTH`）、逻辑时间、table epoch、SHA-256 canonical checksum、
entries、tombstones 和 health updates。提交顺序为：

1. 校验 canonical checksum；
2. 处理相同 `batch_id` 的幂等重放和同 ID 不同内容冲突；
3. 检查 source sequence 高水位；
4. 对所有 entry、tombstone、health update 做身份/代次/容量预校验；
5. 全部通过后才提交 entry、tombstone、server health 和 sequence high-water；
6. 任一记录失败时整批拒绝，不产生部分提交。

默认 `MemoryLimits` 对五类题面状态给出真实条目数和近似字节数上限：

| 状态族 | 默认条目上限 | 默认字节上限 | 策略 |
| --- | ---: | ---: | --- |
| `stick_entries` | 200,000 | 64 MiB | fail-closed |
| `sync_batches` | 20,000 | 32 MiB | LRU，保留最近批次载荷/回执 |
| `waiting_connections` | 20,000 | 16 MiB | fail-closed，带 3s deadline |
| `server_map` | 4,096 | 4 MiB | fail-closed |
| `table_snapshots` | 64 | 64 MiB | LRU |
| `stick_tombstones` | 200,000 | 32 MiB | fail-closed |
| `address_leases` / `client_identities` | 100,000 | 8 MiB | fail-closed |
| decision/finding rings | 20,000 / 10,000 | 有界 `deque` | 环形采样 |

字节数通过递归估算 dataclass、字符串、容器和共享对象开销；`memory_report()` 输出每个 store 的
当前条目、估算字节、峰值、拒绝数和淘汰数。压力测试用小上限证明这些不是只写在文档里的数字。

## 代码结构

```text
haproxy_stick_table_sync_validator/
  models.py          # 领域模型、枚举、拒绝码、批次/条目/决策
  bounded.py         # BoundedMap/BoundedQueue/MemoryLimits/字节估算
  hashing.py         # canonical JSON 与 SHA-256 checksum
  errors.py          # 校验器异常
  engine.py          # SafeStickCluster：围栏、事务批次、路由、等待、审计、内存报告
  legacy.py          # LegacyStickCluster：朴素 last-write-wins 负面对照
  scenario.py        # 确定性流量、canonical 时间线、双平面运行、门禁、压力、验收报告
  slo.py             # 3s/85%/零离线命中/双后端等 SLO 判定
  config_audit.py    # HAProxy 配置硬化指令审计
  cli.py             # demo/acceptance/pressure/benchmark/check-slo
  __main__.py        # python -m 入口
tests/               # 26 个 unittest
configs/             # 可审计的 HAProxy 硬化配置样例
examples/             # 真实测量 JSON 样例
artifacts/           # 运行生成的 acceptance-report.json
run_checks.sh        # 编译 + 测试 + 压力 + 验收 + demo
run_validator.py      # 仓库根 CLI 便捷入口
pyproject.toml        # 无第三方依赖的打包元数据
```

## 编程接口

```python
from haproxy_stick_table_sync_validator import (
    MemoryLimits,
    run_acceptance,
    run_canonical,
    run_legacy_canonical,
    run_pressure,
)

result = run_canonical(load_requests=12_000, seed=82300)
assert result.passed
assert result.metrics["persistence_hit_ratio"] >= 0.85
assert result.metrics["offline_sticky_hits"] == 0
assert result.violations == []

legacy = run_legacy_canonical(load_requests=12_000, seed=82300)
assert legacy["all_pathologies_detected"]

pressure = run_pressure()
assert pressure["status"] == "PASS"

report = run_acceptance(
    output="artifacts/acceptance-report.json",
    load_requests=12_000,
    seeds=(82300, 7, 42),
)
assert report["status"] == "PASS"

small_engine_limits = MemoryLimits(stick_entries=10_000, server_map=512)
```

## 与真实 HAProxy 的映射

`configs/haproxy-stick-table-safe.cfg` 给出了可直接作为评审起点的配置方向：

- 使用 `peers` 同步 stick table，并为 `stick-table` 设置 `size`、`len`、`expire`；
- cookie 持久化使用不透明、可轮换的 cookie key；source-IP table 作为无 cookie 客户端的补充；
- 后端启用 `option httpchk`、`inter 1s fall 2 rise 3`，使健康检测和 3 秒重绑目标匹配；
- server 行显式配置稳定 `id`、`check`、`maxconn`；
- 管理 socket 用于原子化 clear table 和运行时观察；
- 对相同 server ID/地址的新实例，发布配置代次后先确认健康，再 clear/reset table epoch，
  并让所有 peer 应用 reset watermark 和权威快照。

需要注意：原生 HAProxy stick-table peer sync 是最终一致的数据同步协议，不应把本验证器中的
强 CAS/权威快照语义误认为现有 HAProxy 全部内置能力。接入生产时，应把 `server_generation`、
`table_epoch`、`address_epoch`、incarnation/tombstone 和批次 fencing 映射到配置发布/控制面或
旁路对账器；真实 SLO 应由 HAProxy runtime API、peer 同步统计、健康检查和负载观测数据填充。

## 测试覆盖

- 有界容器：条目/字节硬上限、LRU、队列拒绝、替换记账、递归字节估算。
- 身份围栏：地址复用、server generation、table reset、tombstone 复活、CAS incarnation、等待超时。
- Canonical：9 个安全门禁、命中率、零离线命中、3 秒收敛、最终单后端、攻击拒绝码、多 seed。
- 负面对照：过期/删除复活、地址继承、健康覆盖、离线粘性、双后端和 epoch 分叉全部被检出。
- 压力：五类指定状态存储真实触顶或 LRU 封顶。
- SLO/配置/CLI：阈值边界、坏配置失败、子进程生成 PASS JSON、`check-slo` 样例。
