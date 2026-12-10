# OpsView SaaS 集成 API

本文面向 **SaaS 后端和子服务器运维人员**。覆盖 SaaS 专用机器 API；浏览器面板、网站访客接口及 SaaS 自身接口不在此列。

- **契约版本：** OpenAPI `1.58.0`，机器可读契约含 132 条路径、178 个 HTTP 操作。
- **API 前缀：** `/api/v1/integrations/saas`。接口表中的路径均相对此前缀。
- **机器可读契约：** [openapi.json](../server/internal/saasintegration/openapi.json)。字段类型、长度、枚举、完整响应和各接口的错误状态以该文件和目标节点实际提供的契约为准。
- **节点配置与核对：** [运维接入说明](saas-integration.md)。接口列入契约不代表已在任意节点启用或已接入 SaaS 发布队列。

## 连接与鉴权

SaaS 使用 HTTPS 和双向 TLS 1.3 连接 OpsView 的独立集成监听。SaaS 校验服务端证书和主机名；OpsView 校验客户端证书，并按证书指纹映射到机器身份。随后按节点、权限（scope）、站点归属及功能开关鉴权。集成监听默认关闭，端口由运维配置；下例的 `18443` 仅为示例，不是浏览器面板端口。

先请求 `GET /node` 获取 `node_id`、`opsview_version`、`api_version`、`capabilities` 和节点库存。连接既有节点时，须将返回的 `node_id` 与预先登记值比对；能力未声明时不要调用对应功能。节点库存不能代替部署预检。 `api_version` 是节点协议主版本，与本文的 OpenAPI 版本号含义不同。

```bash
curl --fail-with-body \
  --cacert /etc/saas/opsview-ca.pem \
  --cert /etc/saas/opsview-client.pem \
  --key /etc/saas/opsview-client.key \
  https://ops-node.example.com:18443/api/v1/integrations/saas/node
```

- 除 `/node` 和 `/openapi.json` 外，调用时按契约带一个 `SaaS-Node-ID` 头，值为预期节点 ID。没有浏览器 Cookie、登录密码或 Bearer 令牌。
- `{site}` 是 SaaS 内部站点 ID，不是访问网址里的短编号；`{request}` 是调用方持久保存的请求 ID。两者均为 32 位小写十六进制，`{digest}` 是 64 位小写 SHA-256。响应中的 `task_id` 是服务端任务 ID，不能替代原请求 ID。
- JSON 请求体用 `Content-Type: application/json`；无请求体的操作不传 `{}`。接口不使用 URL 查询串；列表游标走对应请求头。
- 生产上只让 SaaS 主服务器访问机器监听。证书轮换时沿用原机器身份（principal），否则无法查询该身份的历史任务。

## 新版绑定与环境配置

使用一次性凭证提交 SaaS 公钥后，两端显示同一个校验码。在 OpsView 核对并确认后，由 SaaS 使用原请求取回机器证书。配置环境需要 OpsView 管理员对该连接单独授权。原机器身份迁入新版仍沿用原站点和节点登记。

| 方法 | 路径 | 请求或响应 |
| --- | --- | --- |
| `GET` | `/environment` | 检测 Web 入口、专属 MySQL、SSL、网站入口和部署组件 |
| `PUT` | `/environment/{request}` | 受理配置任务或返回原任务回执 |
| `GET` | `/environment/{request}` | 查询原任务及当前阶段 |

凭证、私钥和 MySQL 管理密码不出现在环境接口回执中。提交超时后，使用同一绑定和同一请求编号查询。只有任务结束且现场复检为 `ready`，该节点才可参与新站分配。SaaS 对声明 `environment_required` 的绑定同步新站 MySQL 默认值；已有站点沿用原存储。

## 首次发布与更新

1. **准备站点。** 读取节点能力，再调用 `POST /sites/{site}/deployment-preflight` 核对部署条件。拿到短期 `preflight_token` 后，使用同一组 `domain`、`name`、`estimated_bytes`、可选 `mysql_instance_id` 和该凭证提交建站请求。准备成功时站点仍停用。若节点启用首次证书 API，可按准备回执的 `resource_version` 为站点申请证书；证书就绪后取最新资源版本。
2. **上传已构建的包。** 提交包含 `schema`、`release_id`、`source_sha256`、`files` 的 `UploadManifest`。包含动态定义时用 `schema: 2`，并带 `runtime` 的独立摘要和大小。文件用逻辑 URL，每包含两个终端的首页。先用 blob 的 `GET` 查远端 `offset`，以 `PUT` 上传最多 1 MiB 的二进制块，带 `Upload-Offset`、`Upload-SHA256` 和实际 `Content-Length`。`Upload-SHA256` 是该块的摘要；URL 中的 `{digest}` 是完整文件摘要。
3. **校验候选。** 传完调用上传会话的 `/verify`；`verified` 只表示包收齐。再以 `resource_version`、`upload_request_id`、`manifest_sha256` 提交私有候选校验，取回候选请求和回执。不把 `static_verified` 或 `runtime_verified` 当作上线结果。
4. **切换并核对。** 正式激活时提交 `resource_version`、`candidate_request_id`、`manifest_sha256`。更新已上线站点时还须带 `expected_active_revision`。回滚使用 `resource_version`、`expected_active_revision`、`rollback_to_revision`，不同时提交候选参数。用激活 `GET` 核对原请求；只有响应确认 `active` 且与预期节点、站点、请求和清单一致，才显示「已发布」。历史列表只用来查历史。

## 回执、异常和重试

写操作超时、网络中断或收到 `503` 时，先查询同节点、同站点的**原请求**。若响应允许续接，再调用该操作的 `/continue`、`/resume` 或 `/reconcile`；这三种操作不会被视为互换。不要为了恢复同一任务而生成新 ID，也不要在未核对的情况下换节点。接口允许取消时，按回执的 `can_cancel` 和对应约束处理。预检凭证过期或资源版本漂移时，先核对原任务，再按当前现场重新评估。

- `200`：接口成功返回；还要看响应的业务状态。`202`：已受理或返回原任务，不能据此判定已完成。诸如 `queued`、`running`、`recorded`、`reconcile` 都不能作为发布成功。
- 业务错误通常为 JSON 对象，例如 `{"code":"NODE_IDENTITY_MISMATCH"}`。TLS 握手失败没有 HTTP 状态；未挂载的接口也可能返回普通 `404`。除 HTTP 状态外，应读取返回的错误码和业务回执。
- `400` 请求格式或字段无效；`403` 机器身份或授权不满足；`404` 资源、原请求或接口不可用；`405` 方法不允许；`409` 请求、版本、状态或偏移冲突；`412` 预期节点不匹配。
- 分块上传遇到偏移冲突时，按响应 `Upload-Offset` 或重新查询的偏移续传。`422` 处理摘要校验不符；`507` 表示上传暂存限额不足。`503` 若有 `Retry-After`，按提示退避，仍先核对原写入请求。

## 接口索引

下表列出每项操作的最低动作权限；节点配置、站点归属和前置授权也须满足。请求列中的 `?` 表示字段或请求头可选或有条件必填，具体条件见上文及 OpenAPI。响应列只列成功 HTTP 状态和响应结构，异步操作仍须核对业务状态。

### 节点发现与站点查询

| 方法 | 路径 | 权限 | 请求体或额外请求头 | 成功响应 |
| --- | --- | --- | --- | --- |
| `GET` | `/node` | `node.read` | `SaaS-Include-Node-Health: 1`? | 200 · `Node` |
| `GET` | `/openapi.json` | `node.read` | — | 200 · OpenAPI JSON |
| `GET` | `/sites` | `site.read` | `SaaS-Site-After`? | 200 · `sites`、`next_site_after`? |
| `GET` | `/sites/{site}` | `site.read` | — | 200 · `ManagedSite` |
| `GET` | `/sites/{site}/health` | `site.health` | — | 200 · `ManagedSiteHealth` |

### 站点设置编辑

站点详情里的 `edit_baseline` 是登记值。编辑要附上资源版本、策略版本、当前发布修订和模式；首次发布前使用空修订和 `prepared`。名称遵守面板资源名称规则，或沿用有效的站点域名；备注支持 UTF-8，期限以 UTC 秒表示。三个设置字段均必填，空备注或空期限表示清除。编辑权限不能切换访问模式或改域名。

| 方法 | 路径 | 权限 | 请求体 | 成功响应 |
| --- | --- | --- | --- | --- |
| `PUT` | `/sites/{site}/edit-requests/{request}` | `site.edit` | `SiteEditSpec` | 202 · `SiteEditReceipt` |
| `GET` | `/sites/{site}/edit-requests/{request}` | `site.edit` | — | 200 · `SiteEditReceipt` |
| `POST` | `/sites/{site}/edit-requests/{request}/continue` | `site.edit` | — | 202 · `SiteEditReceipt` |

### 解除纳管

预检核对原站入口、发布修订和访问策略版本。确认凭证只适用于同一请求，三分钟内有效。处理结果不明时查询原请求。解除只收回机器管理权；原站、数据库、证书、发布版本和归档继续保留。SaaS 不能据此释放容量。

| 方法 | 路径 | 权限 | 请求体 | 成功响应 |
| --- | --- | --- | --- | --- |
| `POST` | `/sites/{site}/detach-requests/{request}/preflight` | `site.detach` | `SiteDetachSpec` | 200 · `SiteDetachPreview` |
| `PUT` | `/sites/{site}/detach-requests/{request}` | `site.detach` | `SiteDetachInput` | 200 · `SiteDetachReceipt` |
| `GET` | `/sites/{site}/detach-requests/{request}` | `site.detach` | — | 200 · `SiteDetachReceipt` |

### 部署预检与建站准备

留言默认使用本站 SQLite。选用 `message_storage: "mysql"` 时必须同时指定 `mysql_instance_id`，且节点启用 `enable_mysql_messages`、机器身份具备 `site.messages.mysql`、实例为节点批准的原生本地 MySQL。遇到 `MYSQL_MESSAGE_STORAGE_NOT_READY` 不自动退回 SQLite。准备、改密和迁库均保持本站专属运行账号及私有凭据绑定。

| 方法 | 路径 | 权限 | 请求体或额外请求头 | 成功响应 |
| --- | --- | --- | --- | --- |
| `POST` | `/sites/{site}/deployment-preflight` | `site.provision` | `ProvisionSpec`：`domain`、`name`、`estimated_bytes`、`mysql_instance_id`?、`message_storage`? | 200 · `ProvisionCheck` |
| `POST` | `/sites/{site}/provision-preflight` | `site.provision` | `ProvisionSpec`：`domain`、`name`、`estimated_bytes`、`mysql_instance_id`?、`message_storage`? | 200 · `ProvisionCheck` |
| `GET` | `/sites/{site}/provisions/{request}` | `site.provision` | — | 200 · `ProvisionReceipt` |
| `PUT` | `/sites/{site}/provisions/{request}` | `site.provision` | `ProvisionInput`：`domain`、`name`、`estimated_bytes`、`mysql_instance_id`?、`message_storage`?、`preflight_token` | 202 · `ProvisionReceipt` |
| `POST` | `/sites/{site}/provisions/{request}/reconcile` | `site.provision` | — | 202 · `ProvisionReceipt` |
| `POST` | `/sites/{site}/provisions/{request}/resume` | `site.provision` | — | 202 · `ProvisionReceipt` |
| `GET` | `/sites/{site}/provisions/{request}/abandon` | `site.provision.abandon` | — | 200 · `ProvisionAbandonReceipt` |
| `POST` | `/sites/{site}/provisions/{request}/abandon` | `site.provision.abandon` | — | 200 · `ProvisionAbandonReceipt` |

### 发布包上传与候选校验

候选检查使用私有入口，不切换正式 Nginx。已验证文件只在允许的同站、同机器身份范围内复用。

| 方法 | 路径 | 权限 | 请求体或额外请求头 | 成功响应 |
| --- | --- | --- | --- | --- |
| `GET` | `/sites/{site}/candidates/{request}` | `release.candidate` | — | 200 · `StaticCandidateReceipt` |
| `PUT` | `/sites/{site}/candidates/{request}` | `release.candidate` | `StaticCandidateInput`：`resource_version`、`upload_request_id`、`manifest_sha256` | 200 · `StaticCandidateReceipt` |
| `POST` | `/sites/{site}/release-preflight` | `release.preflight` | `LocalPreflightInput`：`domain`、`estimated_bytes` | 200 · `LocalPreflight` |
| `GET` | `/sites/{site}/uploads/{request}` | `release.read` | — | 200 · `UploadReceipt` |
| `PUT` | `/sites/{site}/uploads/{request}` | `release.write` | `UploadManifest`：`schema`、`release_id`、`source_sha256`、`runtime`?、`files` | 200 · `UploadReceipt` |
| `DELETE` | `/sites/{site}/uploads/{request}` | `release.cancel` | — | 200 · `UploadReceipt` |
| `GET` | `/sites/{site}/uploads/{request}/blobs/{digest}` | `release.read` | — | 200 · `BlobReceipt` |
| `PUT` | `/sites/{site}/uploads/{request}/blobs/{digest}` | `release.write` | 二进制分块（`application/octet-stream`）；`Upload-Offset`；`Upload-SHA256` | 200 · `BlobReceipt` |
| `POST` | `/sites/{site}/uploads/{request}/verify` | `release.write` | — | 200 · `UploadReceipt` |

### 正式发布、回滚与版本

| 方法 | 路径 | 权限 | 请求体或额外请求头 | 成功响应 |
| --- | --- | --- | --- | --- |
| `GET` | `/sites/{site}/activations/{request}` | `release.activate` | — | 200 · `ActivationRecord` |
| `PUT` | `/sites/{site}/activations/{request}` | `release.activate` | `ActivationSpec`：`resource_version`、`expected_active_revision`?、`candidate_request_id`?、`manifest_sha256`?、`rollback_to_revision`?（发布或回滚二选一，见上文） | 202 · `ActivationRecord` |
| `POST` | `/sites/{site}/activations/{request}/cancel` | `release.activate` | — | 200 · `ActivationRecord` |
| `POST` | `/sites/{site}/activations/{request}/continue` | `release.activate` | — | 202 · `ActivationRecord` |
| `GET` | `/sites/{site}/activations/{request}/diff/{base}` | `release.activate` | — | 200 · `VersionDifference` |
| `GET` | `/sites/{site}/versions` | `release.activate` | `SaaS-Version-Before`? | 200 · `ManagedVersions` |
| `POST` | `/sites/{site}/release-retirements/{request}/preflight` | `release.retire` | `ReleaseRetireSpec`：`resource_version`、`active_revision`、`target_revision` | 200 · `ReleaseRetirePreview` |
| `PUT` | `/sites/{site}/release-retirements/{request}` | `release.retire` | `ReleaseRetireInput`：上一步原参数及 `confirmation` | 200 · `ReleaseRetireReceipt` |
| `GET` | `/sites/{site}/release-retirements/{request}` | `release.retire` | — | 200 · `ReleaseRetireReceipt` |
| `POST` | `/sites/{site}/release-reclaims/{request}/preflight` | `release.reclaim` | `ReleaseRetireSpec`：`resource_version`、`active_revision`、`target_revision` | 200 · `ReleaseRetirePreview` |
| `PUT` | `/sites/{site}/release-reclaims/{request}` | `release.reclaim` | `ReleaseRetireInput`：上一步原参数及 `confirmation` | 202 · `ReleaseReclaimReceipt` |
| `GET` | `/sites/{site}/release-reclaims/{request}` | `release.reclaim` | — | 200 · `ReleaseReclaimReceipt` |
| `POST` | `/sites/{site}/release-reclaims/{request}/continue` | `release.reclaim` | — | 202 · `ReleaseReclaimReceipt` |
| `POST` | `/sites/{site}/release-reclaims/{request}/cancel` | `release.reclaim` | — | 200 · `ReleaseReclaimReceipt` |

旧修订退役后仍列在历史中，带 `retired_at`，不可再用作回滚来源。退役不回收安装文件，也不停止版本服务；不同修订可能共用当前线上清单。控制进程中断或写入超时时按原请求查询；退役和回执在同一事务中提交。

物理回收要求同一清单对应的所有发布修订均退役，当前线上清单不能回收。必须通过独立预检、确认和任务核对；只有 `reclaimed` 表示安装文件已核实移除。回收后历史增加 `reclaimed_at`；已回收产物不再支持版本差异，也不能再次用原清单激活。站点共享运行数据、备份及上传暂存不属于此操作。

### 访问策略与站点诊断

停用或维护不会清除发布版本、留言或计数。诊断只返回授权范围内的固定字段，不返回原始日志。

| 方法 | 路径 | 权限 | 请求体或额外请求头 | 成功响应 |
| --- | --- | --- | --- | --- |
| `GET` | `/sites/{site}/diagnostics/operations` | `site.diagnostics.read` | — | 200 · `SiteOperationDiagnostics` |
| `GET` | `/sites/{site}/policy` | `site.policy.read` | — | 200 · `SitePolicy` |
| `GET` | `/sites/{site}/policy-requests/{request}` | `site.policy.write` | — | 200 · `SitePolicyReceipt` |
| `PUT` | `/sites/{site}/policy-requests/{request}` | `site.policy.write` | `SitePolicySpec`：`resource_version`、`policy_version`、`installed_revision`、`mode` | 202 · `SitePolicyReceipt` |
| `POST` | `/sites/{site}/policy-requests/{request}/continue` | `site.policy.write` | — | 202 · `SitePolicyReceipt` |

### 站点回收与恢复

回收和恢复各有独立权限，已回收域名继续保留。确认凭证只允许在原站、原请求和核验过的停用基线使用；关联数据库默认保留。

| 方法 | 路径 | 权限 | 请求体或额外请求头 | 成功响应 |
| --- | --- | --- | --- | --- |
| `POST` | `/sites/{site}/recycle-preflight` | `site.recycle.preflight` | `SiteRecycleBaseline` | 200 · `SiteRecycleCheck` |
| `POST` | `/sites/{site}/recycle-requests/{request}/preflight` | `site.recycle` | `SiteRecycleSpec` | 200 · `SiteLifecycleConfirmation` |
| `PUT` | `/sites/{site}/recycle-requests/{request}` | `site.recycle` | `SiteRecycleInput` | 202 · `SiteRecycleReceipt` |
| `GET` | `/sites/{site}/recycle-requests/{request}` | `site.recycle` | — | 200 · `SiteRecycleReceipt` |
| `POST` | `/sites/{site}/recycle-requests/{request}/continue` | `site.recycle` | — | 202 · `SiteRecycleReceipt` |
| `POST` | `/sites/{site}/recycle-requests/{request}/cancel` | `site.recycle` | — | 200 · `SiteRecycleReceipt` |
| `POST` | `/sites/{site}/restore-requests/{request}/preflight` | `site.restore` | `SiteRestoreSpec` | 200 · `SiteLifecycleConfirmation` |
| `PUT` | `/sites/{site}/restore-requests/{request}` | `site.restore` | `SiteRestoreInput` | 202 · `SiteRestoreReceipt` |
| `GET` | `/sites/{site}/restore-requests/{request}` | `site.restore` | — | 200 · `SiteRestoreReceipt` |
| `POST` | `/sites/{site}/restore-requests/{request}/continue` | `site.restore` | — | 202 · `SiteRestoreReceipt` |
| `POST` | `/sites/{site}/restore-requests/{request}/cancel` | `site.restore` | — | 200 · `SiteRestoreReceipt` |

### 跨节点恢复：源站 SQLite 封存

节点配置 `enable_site_source_handoff` 默认关闭，依赖站点回收和恢复能力。必须核对原 410 入口、原回收归档及运行状态。有已绑定 MySQL 的站点需源端显式开启 MySQL 封存、具备 `site.handoff.source.mysql`，并且源实例到目标节点及目标实例的组合在身份授权中；`mysql_source` 固定该绑定。确认同时固定目标节点和原目标请求。排队时即阻止同站恢复，已领取后不能取消。历史回收回执继续可查。

| 方法 | 路径 | 权限 | 请求体 | 成功响应 |
| --- | --- | --- | --- | --- |
| `POST` | `/sites/{site}/source-handoffs/{request}/preflight` | `site.handoff.source` | `SiteSourceHandoffSpec` | 200 · `SiteLifecycleConfirmation` |
| `PUT` | `/sites/{site}/source-handoffs/{request}` | `site.handoff.source` | `SiteSourceHandoffInput` | 202 · `SiteSourceHandoffReceipt` |
| `GET` | `/sites/{site}/source-handoffs/{request}` | `site.handoff.source` | — | 200 · `SiteSourceHandoffReceipt` |
| `POST` | `/sites/{site}/source-handoffs/{request}/continue` | `site.handoff.source` | — | 202 · `SiteSourceHandoffReceipt` |
| `POST` | `/sites/{site}/source-handoffs/{request}/cancel` | `site.handoff.source` | — | 200 · `SiteSourceHandoffReceipt` |
| `GET` | `/sites/{site}/source-handoffs/{request}/download` | `site.handoff.source` | — | 200 · 私有二进制流 |
| `PUT` | `/sites/{site}/source-handoffs/{request}/retirement` | `site.handoff.source` 和 `site.handoff.source.retire` | `SiteSourceRetirementInput` | 202 · `recorded` |
| `GET` | `/sites/{site}/source-handoffs/{request}/retirement` | 同上 | — | 200 · `SiteSourceRetirementReceipt` |
| `PUT` | `/sites/{site}/source-handoffs/{request}/domain-retirement` | 上述源退役权限及整组域名授权 | `DomainRuntimeAttestation` | 202 · `recorded` |
| `GET` | `/sites/{site}/source-handoffs/{request}/domain-retirement` | 同上 | — | 200 · `SiteSourceDomainRetirementReceipt` |

源站退役须另行开启 `enable_site_source_retirement`。调用方须先核实原目标任务和暂存回执、实际安装修订、站点仍停用和两份摘要。退役只撤下源站入口并等待旧 Nginx worker 退出，保留原有私有资源。请求不明时只读原请求；只有独立查询返回 `retired`，才可用于容量交接。

只有复核实际入口、已停止的补传进程及原封存包后的 `sealed` 有 SQLite 字节数、SHA-256 和封存时间。下载核对同一个回执，原响应包含 `Cache-Control: no-store`、`Content-Length`、`X-SaaS-State-SHA256`。流中断或同长度摘要不符必须丢弃私有暂存。封存只冻结源站留言状态，不属于源资源退役、目标站启用或容量释放。

### 跨节点恢复：目标站 SQLite 暂存

| 方法 | 相对路径 | 权限 | 请求 | 成功响应 |
|---|---|---|---|---|
| `PUT` | `/sites/{site}/target-handoffs/{request}` | `site.handoff.target.stage` | 目标资源修订和互斥的 `attestation` 或 `mysql_attestation` | 202 · `SiteTargetHandoffReceipt` |
| `GET` | `/sites/{site}/target-handoffs/{request}` | `site.handoff.target.stage` | — | 200 · `SiteTargetHandoffReceipt` |
| `PUT` | `/sites/{site}/target-handoffs/{request}/payload` | `site.handoff.target.stage` | 私有二进制流，各段长度和 SHA-256 与源签名一致 | 200 · `SiteTargetHandoffReceipt` |
| `POST` | `/sites/{site}/target-handoffs/{request}/reconcile` | `site.handoff.target.stage` | — | 200 · `SiteTargetHandoffReceipt` |

`reserved` 仅保留请求；`staged` 才表示私有数据已核验。传输结果不明时查原请求；`reconcile` 保留原编号，先核对，不另开任务。使用同一 `{request}` 和 `target_handoff_receipt_id` 提交首次发布，并同时持有 `release.activate`。候选版本必须与源清单摘要一致。`activated` 是暂存已被消费的历史回执；只有激活状态接口返回 `active`，并带同一暂存回执编号，才证明实际 HTTPS 和原恢复文件均核验成功。两种回执均不证明源站退役。

### 主域名切换

只以当前已发布版本为基线。候选只允许变更域名引用；新证书和实际 HTTPS 入口核验通过后才启用新域名。

| 方法 | 路径 | 权限 | 请求体或额外请求头 | 成功响应 |
| --- | --- | --- | --- | --- |
| `POST` | `/sites/{site}/domain-change-preflight` | `site.domain.preflight` | `DomainChangeBaseline`：`resource_version`、`expected_active_revision`、`active_manifest_sha256`、`new_domain` | 200 · `DomainChangeCheck` |
| `GET` | `/sites/{site}/domain-requests/{request}` | `site.domain.switch` | — | 200 · `DomainSwitchReceipt` |
| `PUT` | `/sites/{site}/domain-requests/{request}` | `site.domain.switch` | `DomainSwitchInput`：`resource_version`、`expected_active_revision`、`active_manifest_sha256`、`new_domain`、`candidate_request_id`、`new_manifest_sha256` | 202 · `DomainSwitchReceipt` |
| `POST` | `/sites/{site}/domain-requests/{request}/cancel` | `site.domain.switch` | — | 200 · `DomainSwitchReceipt` |
| `POST` | `/sites/{site}/domain-requests/{request}/continue` | `site.domain.switch` | — | 202 · `DomainSwitchReceipt` |
| `GET` | `/sites/{site}/domain-aliases` | `site.domain.alias` | — | 200 · `SiteAliasList` |
| `POST` | `/sites/{site}/alias-requests/{request}/preflight` | `site.domain.alias` | `SiteAliasInput` | 200 · `SiteAliasPreflight` |
| `PUT` | `/sites/{site}/alias-requests/{request}` | `site.domain.alias` | `SiteAliasInput` | 202 · `SiteAliasReceipt` |
| `GET` | `/sites/{site}/alias-requests/{request}` | `site.domain.alias` | — | 200 · `SiteAliasReceipt` |
| `POST` | `/sites/{site}/alias-requests/{request}/continue` | `site.domain.alias` | — | 202 · `SiteAliasReceipt` |
| `POST` | `/sites/{site}/alias-requests/{request}/cancel` | `site.domain.alias` | — | 200 · `SiteAliasReceipt` |

### HTTPS 证书

首次签发用于仍停用的准备站点，线上续期和导入另行授权。证书导入的 PEM 内容不得写入普通日志。

| 方法 | 路径 | 权限 | 请求体或额外请求头 | 成功响应 |
| --- | --- | --- | --- | --- |
| `GET` | `/sites/{site}/certificate-imports/{request}` | `site.certificate.import` | — | 200 · `ImportCertificateReceipt` |
| `PUT` | `/sites/{site}/certificate-imports/{request}` | `site.certificate.import` | `ImportCertificateSpec`：`resource_version`、`installed_revision`、`expected_certificate_sha256`、`certificate_chain_pem`、`private_key_pem` | 202 · `ImportCertificateReceipt` |
| `POST` | `/sites/{site}/certificate-imports/{request}/cancel` | `site.certificate.import` | — | 200 · `ImportCertificateReceipt` |
| `POST` | `/sites/{site}/certificate-imports/{request}/continue` | `site.certificate.import` | — | 202 · `ImportCertificateReceipt` |
| `GET` | `/sites/{site}/certificate-renewals` | `site.certificate.renew` | — | 200 · `RenewCertificateReceipt` |
| `GET` | `/sites/{site}/certificate-renewals/{request}` | `site.certificate.renew` | — | 200 · `RenewCertificateReceipt` |
| `PUT` | `/sites/{site}/certificate-renewals/{request}` | `site.certificate.renew` | `RenewCertificateSpec`：`resource_version`、`installed_revision`、`expected_certificate_sha256` | 202 · `RenewCertificateReceipt` |
| `POST` | `/sites/{site}/certificate-renewals/{request}/cancel` | `site.certificate.renew` | — | 200 · `RenewCertificateReceipt` |
| `POST` | `/sites/{site}/certificate-renewals/{request}/continue` | `site.certificate.renew` | — | 202 · `RenewCertificateReceipt` |
| `GET` | `/sites/{site}/certificates/{request}` | `site.certificate.issue` | — | 200 · `PreparedCertificateReceipt` |
| `PUT` | `/sites/{site}/certificates/{request}` | `site.certificate.issue` | `PreparedCertificateSpec`：`resource_version` | 202 · `PreparedCertificateReceipt` |
| `POST` | `/sites/{site}/certificates/{request}/cancel` | `site.certificate.issue` | — | 200 · `PreparedCertificateReceipt` |
| `POST` | `/sites/{site}/certificates/{request}/continue` | `site.certificate.issue` | — | 202 · `PreparedCertificateReceipt` |

### 专属 MySQL 运维

仅限当前身份、站点及批准实例的专属库。回收、恢复、永久清理、迁移以及清理迁移源都是独立操作；备份接口返回回执而不交付私有文件或密码。

| 方法 | 路径 | 权限 | 请求体或额外请求头 | 成功响应 |
| --- | --- | --- | --- | --- |
| `GET` | `/sites/{site}/database` | `site.database.read` | — | 200 · `DedicatedDatabase` |
| `GET` | `/sites/{site}/database/backup-requests/{request}` | `site.database.backup` | — | 200 · `DatabaseBackupReceipt` |
| `PUT` | `/sites/{site}/database/backup-requests/{request}` | `site.database.backup` | `DatabaseBackupSpec`：`resource_version` | 202 · `DatabaseBackupReceipt` |
| `POST` | `/sites/{site}/database/backup-requests/{request}/cancel` | `site.database.backup` | — | 200 · `DatabaseBackupReceipt` |
| `POST` | `/sites/{site}/database/backup-requests/{request}/continue` | `site.database.backup` | — | 202 · `DatabaseBackupReceipt` |
| `GET` | `/sites/{site}/database/grant-requests/{request}` | `site.database.grant` | — | 200 · `DatabaseGrantReceipt` |
| `PUT` | `/sites/{site}/database/grant-requests/{request}` | `site.database.grant` | `DatabaseGrantSpec`：`resource_version`、`expected_privilege`、`privilege` | 202 · `DatabaseGrantReceipt` |
| `POST` | `/sites/{site}/database/grant-requests/{request}/cancel` | `site.database.grant` | — | 200 · `DatabaseGrantReceipt` |
| `POST` | `/sites/{site}/database/grant-requests/{request}/continue` | `site.database.grant` | — | 202 · `DatabaseGrantReceipt` |
| `GET` | `/sites/{site}/database/health` | `site.database.read` | — | 200 · `DedicatedDatabaseHealth` |
| `GET` | `/sites/{site}/database/migration-cleanup-requests/{request}` | `site.database.migration.cleanup` | — | 200 · `DatabaseMigrationCleanupReceipt` |
| `PUT` | `/sites/{site}/database/migration-cleanup-requests/{request}` | `site.database.migration.cleanup` | `DatabaseMigrationCleanupSpec`：`resource_version`、`stopped_site`、`migration_request_id`、`archive_sha256`、`preflight_token` | 202 · `DatabaseMigrationCleanupReceipt` |
| `POST` | `/sites/{site}/database/migration-cleanup-requests/{request}/cancel` | `site.database.migration.cleanup` | — | 200 · `DatabaseMigrationCleanupReceipt` |
| `POST` | `/sites/{site}/database/migration-cleanup-requests/{request}/continue` | `site.database.migration.cleanup` | — | 202 · `DatabaseMigrationCleanupReceipt` |
| `POST` | `/sites/{site}/database/migration-cleanup-requests/{request}/preflight` | `site.database.migration.cleanup` | `DatabaseMigrationCleanupPreviewSpec`：`resource_version`、`stopped_site`、`migration_request_id`、`archive_sha256` | 200 · `DatabaseMigrationCleanupPreview` |
| `GET` | `/sites/{site}/database/migration-requests/{request}` | `site.database.migrate` | — | 200 · `DatabaseMigrationReceipt` |
| `PUT` | `/sites/{site}/database/migration-requests/{request}` | `site.database.migrate` | `DatabaseMigrationSpec`：`resource_version`、`stopped_site`、`target_instance_id`、`target_instance_version`、`target_label`?、`preflight_token` | 202 · `DatabaseMigrationReceipt` |
| `POST` | `/sites/{site}/database/migration-requests/{request}/cancel` | `site.database.migrate` | — | 200 · `DatabaseMigrationReceipt` |
| `POST` | `/sites/{site}/database/migration-requests/{request}/continue` | `site.database.migrate` | — | 202 · `DatabaseMigrationReceipt` |
| `POST` | `/sites/{site}/database/migration-requests/{request}/preflight` | `site.database.migrate` | `DatabaseMigrationPreviewSpec`：`resource_version`、`stopped_site`、`target_instance_id`、`target_instance_version`、`target_label`? | 200 · `DatabaseMigrationPreview` |
| `GET` | `/sites/{site}/database/note-requests/{request}` | `site.database.note` | — | 200 · `DatabaseNoteReceipt` |
| `PUT` | `/sites/{site}/database/note-requests/{request}` | `site.database.note` | `DatabaseNoteSpec`：`resource_version`、`note` | 200 · `DatabaseNoteReceipt` |
| `GET` | `/sites/{site}/database/purge-requests/{request}` | `site.database.purge` | — | 200 · `DatabasePurgeReceipt` |
| `PUT` | `/sites/{site}/database/purge-requests/{request}` | `site.database.purge` | `DatabasePurgeSpec`：`resource_version`、`stopped_site`、`recycle_request_id`、`archive_sha256`、`preflight_token` | 202 · `DatabasePurgeReceipt` |
| `POST` | `/sites/{site}/database/purge-requests/{request}/cancel` | `site.database.purge` | — | 200 · `DatabasePurgeReceipt` |
| `POST` | `/sites/{site}/database/purge-requests/{request}/continue` | `site.database.purge` | — | 202 · `DatabasePurgeReceipt` |
| `POST` | `/sites/{site}/database/purge-requests/{request}/preflight` | `site.database.purge` | `DatabaseRestoreSpec`：`resource_version`、`stopped_site`、`recycle_request_id`、`archive_sha256` | 200 · `DatabasePurgePreview` |
| `GET` | `/sites/{site}/database/recycle-requests/{request}` | `site.database.recycle` | — | 200 · `DatabaseRecycleReceipt` |
| `PUT` | `/sites/{site}/database/recycle-requests/{request}` | `site.database.recycle` | `DatabaseRecycleSpec`：`resource_version`、`stopped_site`、`preflight_token` | 202 · `DatabaseRecycleReceipt` |
| `POST` | `/sites/{site}/database/recycle-requests/{request}/cancel` | `site.database.recycle` | — | 200 · `DatabaseRecycleReceipt` |
| `POST` | `/sites/{site}/database/recycle-requests/{request}/continue` | `site.database.recycle` | — | 202 · `DatabaseRecycleReceipt` |
| `POST` | `/sites/{site}/database/recycle-requests/{request}/preflight` | `site.database.recycle` | `DatabaseRecyclePreviewSpec`：`resource_version`、`stopped_site` | 200 · `DatabaseRecyclePreview` |
| `GET` | `/sites/{site}/database/restore-requests/{request}` | `site.database.restore` | — | 200 · `DatabaseRestoreReceipt` |
| `PUT` | `/sites/{site}/database/restore-requests/{request}` | `site.database.restore` | `DatabaseRestoreSpec`：`resource_version`、`stopped_site`、`recycle_request_id`、`archive_sha256` | 202 · `DatabaseRestoreReceipt` |
| `POST` | `/sites/{site}/database/restore-requests/{request}/cancel` | `site.database.restore` | — | 200 · `DatabaseRestoreReceipt` |
| `POST` | `/sites/{site}/database/restore-requests/{request}/continue` | `site.database.restore` | — | 202 · `DatabaseRestoreReceipt` |
| `GET` | `/sites/{site}/database/rotation-requests/{request}` | `site.database.rotate` | — | 200 · `DatabaseRotationReceipt` |
| `PUT` | `/sites/{site}/database/rotation-requests/{request}` | `site.database.rotate` | `DatabaseRotationSpec`：`resource_version` | 202 · `DatabaseRotationReceipt` |
| `POST` | `/sites/{site}/database/rotation-requests/{request}/cancel` | `site.database.rotate` | — | 200 · `DatabaseRotationReceipt` |
| `POST` | `/sites/{site}/database/rotation-requests/{request}/continue` | `site.database.rotate` | — | 202 · `DatabaseRotationReceipt` |

### 隔离测试接口

仅限明确配置的回环测试入口，不能作为正式发布或 SaaS 容量放行凭证。

| 方法 | 路径 | 权限 | 请求体或额外请求头 | 成功响应 |
| --- | --- | --- | --- | --- |
| `GET` | `/sites/{site}/test-activations/{request}` | `release.read` | — | 200 · `TestActivationReceipt` |
| `PUT` | `/sites/{site}/test-activations/{request}` | `release.test_activate` | `TestActivationInput` | 200 · `TestActivationReceipt` |


MySQL 目标暂存、读回和激活额外要求 `site.handoff.mysql.prepare` 和已批准实例。备站预检和提交用 `restore_mysql` 准备空库；专属库读回的可选 `handoff` 属性只返回源登记和获准目的实例。在 v2，下载与上传先传 SQLite 段再传 MySQL 段；下载响应额外给出 `X-SaaS-SQLite-State-Bytes` 和 `X-SaaS-MySQL-State-SHA256`。暂存响应回传 MySQL 传输和内容摘要；实际激活与退役响应核对 MySQL 内容摘要及目标停用策略修订。见[集成配置与回执说明](saas-integration.md#1360源目标-mysql-机器接口)。

- 域名组目标接管：`PUT /sites/{site}/target-handoffs/{request}/domain-adoption` 提交原安装对应的源站退役证明并登记停用版本；同路径 GET 仅读历史。 `POST .../domain-adoption/verify` 无请求体，只在原登记的停用版本仍由全组实际入口提供时返回 `verified: true`。需 `site.handoff.target.domains_adopt` 及原运行安装权限。

- OpenAPI 1.54.0：原回收请求的 `GET .../handoff-domains` 包含 `database_binding`（`none` 或 `dedicated`），由已核对的原回收任务和执行器提供。它不返回凭据，也不能替代专属库授权。目标域名组的预检、预留、准备、证书和停用入口按 1.53.0 绑定 `site_expires_at`，原单域请求不变。
