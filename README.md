# 通信安全标准互认台

两个实验室使用同一平台送审各自的通信安全观测。每次运行先冻结口径、采集窗口和两侧采端。客户端与服务器分别提交带签章的合成握手摘要，乱序信息先暂存，收到前置片段后再校验。合规测试区分明确不符合和证据不足。两家机构可以对共同口径中的指定结果做出互认决定，后续撤回停止当前采信，并保留当时决定。

平台使用 Python 3.11 标准库和 SQLite。所有办理均通过本地文件与命令行，可在禁网环境运行。采集输入是由调用者提供的握手观测摘要，系统不连接或探测网络目标。共享签章材料、业务库和备份由本机管理员保管。同一账本内可以复核不同实验室的签发和撤回。

```sh
python3 -m trustledger demo
python3 -m unittest discover -s tests -v
python3 -m compileall -q trustledger tests
```

演示生成两个临时实验室，将结束标记先于观察导入，按两侧证据冻结结果，再比较两个略有差异的口径。双方只确认一项共同结果。最后撤回其中一方的结论并核对旧回执、当前适用性及全库完整性，退出后清理临时数据。

## 角色与本机配置

使用 `python3 -m trustledger --help` 查看命令。先用 `initialise` 初始化本机 SQLite，用 `new-key` 生成保管在本机的审计密钥。用 `ledger --db … --key … register-lab` 及 `register-actor` 登记实验室、角色和个别签章材料。角色包括 `operator`（计划、冻结、重测）、`sensor`（客户侧或服务侧采端）和 `auditor`（审阅、提交互认和审计）。各参与者都须拥有自己的配置。配置文件及交换件由所属系统账户独占，写入拒绝覆盖现有文件。审计副本含原始登记信息，适用同样的保管边界。

普通操作通过 `sign` 生成签章信封，通过 `ledger apply` 验证并办理。信封内含时刻、签章引用和业务编号，同一个信封只受理一次。创建计划等操作可以用新信封和原办理编号重试，正文须保持一致。所有时间为 UTC Unix 秒。采集起点包含在窗口，结束时刻可提交结束标记。运行的送审宽限在采集结束后另计 600 秒。

## 证据流与办理

| 参与者 | 操作 |
| --- | --- |
| 审阅人 | `freeze-profile` 登记一版口径，`retire-profile` 停止用于新运行，`profile-delta` 核对可比范围 |
| 运行经办人 | `start-run` 锁定所用口径及精确的采端代次，`pending` 查看缺口，`freeze-run` 形成冻结判断，`rerun` 形成有独立来源的新计划 |
| 采端 | `collector-manifest` 取得单侧清单，`package` 生成签章 JSONL，再由 `ledger import` 逐行办理。相同片段可用新信封重新送审 |
| 核查人 | `coverage-map` 查看已证实和待补序号，`open-incident` 受理隔离，`review-incident` 查看原始冲突摘要，`conclude-incident` 固化处理意见 |
| 审阅人 | `issue-statement` 独立确认冻结摘要，`compare` 对照两家结论，`offer-recognition` 发起，`decide-recognition` 由对方选择同意范围或退回，`withdraw-statement` 撤回 |

采端观察包含 `specimen`、`connection`、`at`、`transcript` 和 `facts`。两侧具有相同的会话与公开摘要标识并在允许时差内时，平台才将其配对。版本、套件、应用协议和续接方式需要两侧一致。对端信任和名称验证以客户端观察为依据，并要求同一会话存在服务器侧证据。所有规则均基于声明的合成口径，当前可用的控制项见 `assessment/profiles.py`。

最终片段提供其前置摘要和结束时刻。认证通过的并发分叉会停止该次运行继续归档。重新采集产生独立运行编号与挑战，历史证据不会被替换。双方链路都完整且每项通过时，才给出整项符合；确证失败和证据不足分别标示。相同控制定义与场景编号才参与对照。部分互认可以只采信共同确认的一组控制结果。

`export-dossier`、`export-index` 和 `export-history` 生成参与机构限域导出，`ledger verify` 核对固定范围。 `ledger inspect` 从保存的序段重建证据并核对签章、索引与审计链。`ledger backup` 制作受保护的 SQLite 副本，`verify-backup` 验证文件与原检查点是否匹配。
