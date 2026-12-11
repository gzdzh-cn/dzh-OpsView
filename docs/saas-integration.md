# SaaS 集成：节点、建站准备及隔离发布

当前提供节点发现、显式纳管、本机健康检查、停用站点准备及按需配库、私有发布包接收、候选校验和正式 HTTPS 激活及回滚接口。集成监听及激活默认关闭，与浏览器面板分离。另可为机器创建、仍停用的站点申请首次 HTTP-01 证书。已上线站点支持续期、导入证书、启停以及专属数据库的查询、备注、调权、改密、加密备份、回收、同站恢复及永久清理。另有主域名变更、站点备份回收及恢复、解除纳管、发布版本退役与清理、专属库迁移及迁移源单独清理，以及本站留言补传服务。对应权限和启用条件见下文。

## 面板配对和入口切换

「设置 → SaaS 配置」独立维护监听、SaaS 可达地址、来源和建站授权。新实例默认关闭。机器端口与面板认证、开放 API 及面板白名单分别管理。新实例要启用发布时，填写实际企业站入口 IP、证书联系邮箱和条款同意；每站发布仍须单独验证 Nginx、DNS 与证书。

配对凭证以 `ovsaas1.` 开头，首次兑换限 10 分钟。客户端在机器端口协商 TLS 1.3 的 `opsview-saas-pair/1`，在确认服务器证书名称、有效期及 SPKI 摘要后发送一条换行终止的 JSON：`token`、`request`（32 位小写十六进制）和 `csr`（Ed25519 CSR 的无填充 Base64URL DER）。同请求、同 CSR 可核对已兑换结果至到期后 24 小时。原身份接入要求原 mTLS 证书。业务 HTTPS 始终使用 mTLS。配对返回的机器证书有效 90 天。

「发布管理」可以在获准域名中备站，为本站写入名称、备注和到期时间，签发及续期证书，上传、激活和回滚发布。它也可核对并封存尚未受理的备站请求；只有确认未建远端资源时，SaaS 才据此释放名额。数据库运维、访问启停、站点回收和留言补传均不随该凭证授予。旧运维档案需要已有完整发布能力，包括站点配置更新；配对不会扩展原机器身份的权限。

更改端口时保留旧监听。SaaS 使用原身份在「部署管理 → 核验入口」确认同一节点、机器身份与候选监听，提交登记后才向 OpsView 确认。确认后在 OpsView 刷新并关闭旧监听。端口占用、TLS 或网络核验失败时保留旧监听。新地址须被现有的专用服务端证书覆盖。

标准安装只运行一套面板和执行器，并由原生 `ov` 命令维护。SaaS 对接不需要安装第二个面板，也不需要为面板绑定企业站域名；面板仍使用原 IP、端口或已配置的入口。已有隔离实例需要并入标准安装时，先单独核对站点归属、备份和凭据，再安排迁移。

标准 `ov backup` 的面板归档不包含 SaaS 身份、受管版本和留言状态。已配置对接的节点需要在维护窗口保留同一时点的 SQLite、私有 `saas-integration`、执行器状态、运行目录和凭据。普通面板归档可在新目录验证；`ov restore --switch` 不会用它覆盖已配置节点。

## 兼容运维配置

已有节点仍可通过 `opsview serve --saas-integration /etc/opsview/saas-integration.json` 加上现有面板参数启用集成，并沿用运维档案中的证书与已开放能力。建议监听私有运维网，限制从 SaaS 主机访问。配置允许 OpsView 运行用户读取，只能由授权运维修改。面板继续使用原监听，集成配置无效只停用集成并记录日志。

配置字段：

```json
{
  "listen": "127.0.0.1:18443",
  "certificate_file": "/etc/opsview/saas-server.crt",
  "key_file": "/etc/opsview/saas-server.key",
  "client_ca_file": "/etc/opsview/saas-client-ca.crt",
  "allowlist_file": "/etc/opsview/saas-clients.json",
  "enable_release_inbox": false,
  "enable_site_provision": false,
  "enable_site_diagnostics": false,
  "enable_domain_change_preflight": false,
  "enable_static_candidate": false,
  "enable_managed_activation": false,
  "enable_prepared_certificates": false,
  "enable_certificate_renewal": false,
  "enable_automatic_certificate_renewal": false,
  "enable_certificate_import": false,
  "enable_dedicated_database_read": false,
  "enable_dedicated_database_notes": false,
  "enable_dedicated_database_grants": false,
  "enable_dedicated_database_rotation": false,
  "enable_dedicated_database_backup": false,
  "managed_acme_contact": "",
  "managed_acme_terms_accepted": false,
  "managed_ingress_addresses": []
}
```

名单示例（替换演示 ID 和指纹）：

```json
{
  "node_id": "11111111111111111111111111111111",
  "clients": {
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
      "principal": "22222222222222222222222222222222",
      "scopes": ["node.read"],
      "mysql_instances": []
    }
  }
}
```

客户端证书由配置的 CA 核验，名单用客户端证书 **DER 的 SHA-256** 小写十六进制值。名单通过原子替换更新；可先登记新证书再撤销旧证书，下个请求即生效，即便客户端复用了连接。更换 CA、服务端证书或节点 ID 后重启相应服务。不要把服务器私钥、客户私钥或完整面板权限交给另一端。

只准部署隔离测试站时，将 `provision_sites` 限定为该站内部 ID，并在 `provision_exact_domains` 列出单个完整主机名。`provision_domain_suffixes` 仍只授权后缀下的子域名；完整主机名授权不会连带授权其子域名，两个名单均可声明。检查受管 Nginx 是否在 `nginx -V` 中列出 `--with-http_auth_request_module`；旧预编译包缺少此模块时，通过 OpsView 使用经过摘要验证的源码安装，并确认机器接口报告 `nginx_runtime: ready` 后再接入平台。

节点健康检查核对面板登记、执行器中实际安装的软件版本与监听端口，再探测正在提供服务的 Nginx 配置。面板在任务完成后更新账面行修订，账面行号与执行器持久化时间的差异不表示运行配置漂移。预检许可仍绑定面板登记的资源修订。

契约位于 `server/internal/saasintegration/openapi.json`，同样可经双向 TLS 下载。发现不会改变受管站点与面板设置，Nginx 和 MySQL 返回的是登记状态。

## 既有站点

由运维在机器名单中增加 `managed_sites` 映射，键为 SaaS 内部站点 ID，值为明确授权的 OpsView 站点资源 ID。分配 `site.read` 后可查询 `GET /sites` 和 `GET /sites/{site}`；分配 `site.health` 后可查询 `GET /sites/{site}/health`。这些请求须带 `SaaS-Node-ID`。既有站点不自动纳管，站点 ID 不能用本机资源 ID 或路径替代。删除映射撤销相关权限；轮换证书可保留同一身份和映射，同一站点不能映射给另一身份。

健康报告的 `verified_certificate` 仅在本机 HTTPS 实际加载证书与已登记站点及当前发布一致时返回，包含指纹、有效期及来源类型。不会返回证书或私钥字节；这是本机入口证明，不能代替公网 HTTPS 和 DNS 检查。

OpenAPI 1.20.0 增加 `expired_certificate`。只有本机入口仍提供本站原登记指纹、并通过历史有效期内的证书链、域名和发布核对时才返回。此时 `local_ingress` 为 `unavailable`；该指纹可用于提交恢复请求，不能用于发布或核对上线。续期、导入及失败回退仅允许历史验证原登记证书，候选和新证书仍按当前时间验证。

列表返回登记状态、资源版本、域名及 HTTPS 摘要。健康接口对比面板登记、执行器记录和本机 Nginx 配置。正式受管站额外核对本站 Unix socket 的服务身份、本机 HTTPS 的实际发布修订及代表性页面，返回安装修订和待同步留言数；其他站仍用原健康标记。状态区分未配置、停用、维护、到期、漂移、待核对或不可用。本机诊断不能代替公网 DNS 和正式激活回执。

节点可开启 `enable_site_diagnostics`，为指定机器身份单独授予 `site.diagnostics.read`。带 `SaaS-Node-ID` 请求 `GET /sites/{site}/diagnostics/operations` 返回本站、该身份最近更新的最多 25 条建站、发布、证书及访问策略操作。只返回请求和任务编号、动作、任务状态、时间；执行器原始输出、路径、凭据和其他站点一律不返回。用原操作接口核对具体阶段及结果；任务成功不代表当前线上状态。

## 更换主域名的基线预检

节点开启正式激活和 `enable_domain_change_preflight` 后，给机器身份单独配置 `site.domain.preflight` 和 `domain_change_suffixes`。机器创建站点的新域名也必须位于该身份获准的建站后缀下。

- `POST /sites/{site}/domain-change-preflight` 提交 `resource_version`、`expected_active_revision`、`active_manifest_sha256` 和 `new_domain`。该站当前发布必须属于同一身份，且实际 HTTPS、版本和清单一致。检查新域名未与登记绑定冲突，并且 DNS 全部指向节点批准的入口。
- `baseline_verified` 只表示上述只读核对通过；`DOMAIN_CONFLICT` 表示绑定冲突，`DNS_NOT_READY` 表示解析未就绪。预检不会预留域名、签发凭证、读取草稿或修改现有入口。

OpenAPI 1.21.0 增加主域名切换。开启 `enable_domain_switch`，配置节点 ACME 和私有候选，为同一身份另授 `site.domain.switch`。`PUT /sites/{site}/domain-requests/{request}` 在上述基线参数上增加 `candidate_request_id`、`new_manifest_sha256`。候选包只允许替换当前线上版本的原域名引用；草稿差异会在证书申请前被拒绝。

- 受理时预留本站与目标域名。任务依次签发并暂存新证书、校验私有候选、切换上线；失败保留原有效入口。切换保留本站 SQLite、计数与访问策略。
- `GET` 查原请求，仅实际核验新 HTTPS 后返回 `active`。`POST …/continue` 核对并续接原任务；`POST …/cancel` 只取消未领取的任务。中断保留原请求和域名预留，不能改用新请求跳过核对。
- 切换成功后旧域名停止提供本站内容。同域版本可发布和回滚；旧域名的版本仍保留，但不能直接回滚为当前入口。后续证书续期以当前域名为准。

## 站点回收与恢复

OpenAPI 1.22.0 增加 `POST /sites/{site}/recycle-preflight`。节点单独设置 `enable_site_recycle_preflight`，给机器身份授予 `site.recycle.preflight`。提交停用策略版本、安装修订与发布清单摘要，服务端核对本站登记及实际 HTTPS 入口都为停用。结果列明强制备份及数据库影响（无关联库，或保留关联库）；不会预留、备份或回收站点。

OpenAPI 1.23.0 增加本站回收和恢复任务。节点须另设 `enable_site_lifecycle`，并分别授予 `site.recycle`、`site.restore`。

- `POST /sites/{site}/recycle-requests/{request}/preflight` 核对停用入口和安装清单，发放有效期三分钟的 `confirmation`。预检不保留站点；提交时以 `PUT …/recycle-requests/{request}` 携带原参数及凭证，原子预留本站并登记任务。
- 回收先封存发布目录、本站配置、证书和 SQLite 已提交状态，包括 WAL 内的留言和计数。加密归档重新解密并核验后，将实际 HTTP／HTTPS 改为本站 410，再停用本站版本服务。保留域名、私有文件、证书和关联库；不删除共享资源。
- 恢复采用另一个请求 ID。对 `restore-requests/{request}/preflight` 提供同一停用基线、`recycle_request_id` 和 `archive_sha256`，再以 `PUT` 提交原参数和恢复凭证。恢复重新核对归档、站点文件、原证书和入口，只恢复原发布版本。SQLite 主文件确实缺失且无残留日志时，只从该归档恢复本站已提交状态；已存在的文件不覆盖。恢复成功后仍为停用，须另行启用。
- `GET` 查原请求。只有实际验证入口后才返回 `recycled` 或 `restored`。`POST …/continue` 明确续接同一中断任务；`POST …/cancel` 只取消从未领取的排队任务。站点回收待核对及已回收时，仍占用关联资源，不能绕过回收锁重新建站或修改配置；其他站点继续运行。
- 当前恢复要求原节点归属、主题发布树及入口保留可核对。仅丢失受管目录且其他前置资产均可核对时，可按文末的同节点目录恢复流程处理。解除管理使用独立接口。

## 留言补传客户端

`opsview-saas-site --relay-messages --site-directory <本站受管目录>` 是独立的 Linux 进程模式，无访客 socket，也不要求 OpsView 面板进程运行。节点运维人员放置本站凭据后，可用 `executor saas-message-relay --resource <OpsView站点资源ID> --action enable` 安装并启动独立 systemd 服务。使用 `--action disable` 停止补传并取消开机启动；凭据、留言和待同步记录均保留。停用或到期站点不继续发起补传。

- 由运维用 systemd `LoadCredential` 提供 `relay.json`、`relay-ca.pem`、`relay-client.pem`、`relay-client.key`。配置只含 `node_id`、`site_id`、SaaS HTTPS `origin` 及一个或两个 `server_spki_sha256` 指纹。证书和密钥须按站分开，使用本站运行账号及状态目录；仅允许去 SaaS 的 HTTPS 出站连接。
- 当系统不能提供凭据挂载时，可显式指定 `--relay-local-credentials`。凭据路径固定为 `/etc/opsview/saas-relays/<OpsView 站点资源 ID>/`，目录须为 root:本站运行组和 0750，四个文件须同一归属和 0440，父目录由 root 管理并禁止组及其他账号写入。默认模式不会自动降级。
- 协议：`PUT /api/v1/integrations/opsview/sites/{site}/messages/{message}`，TLS 1.3 双向证书认证，不接受重定向。JSON 含 `node_id`、`site_id`、`message_id`、`sha256` 和原留言 JSON 字节的 Base64 `payload`。SaaS 事务提交后用 HTTP 200 返回相同身份与摘要；同站同留言同摘要重试应返回相同回执。
- 节点只清除经确认的待同步记录，保留原留言；站点停用或到期时暂停发送，状态库缺失时不初始化。TLS、错误回执及结果不明自动退避后按原留言重新补传。SaaS 已用独立 mTLS 监听接收入库。两节点验收模拟响应丢失后重传，SaaS MySQL 内只保留一份留言和提交时的表单定义。

## 准备首次部署

在隔离节点设置 `enable_site_provision`，给客户端 `site.provision` 权限，并在名单登记 `provision_domain_suffixes`（允许使用的域名后缀）。可用 `provision_sites` 限定允许新建的站点 ID；明确配置 `provision_auto_enroll: true` 时，允许在授权后缀下申请此前未登记的站点。必须用后缀下的子域名。若需配库，另外在 `mysql_instances` 批准该实例。此设置不授权接管既有网站；同一站点不能同时作为手动纳管和新建目标。`site.read` 或 `site.health` 可读取此节点、此身份创建并仍获授权的站点。自动纳管清单每页最多 128 个站点 ID；如果返回 `next_site_after`，下一次查询在 `SaaS-Site-After` 头中沿用该值。

- `POST /sites/{site}/deployment-preflight` 使用相同参数，额外检查域名 A／AAAA 指向节点获准的入口、Nginx 使用 80 端口、独立站点服务与 systemd 可用。只有开放机器证书、私有包、候选和正式激活，并具备相应权限的身份才可调用；节点发现对应能力为 `site.deployment_preflight`。域名不匹配时返回 `DNS_NOT_READY`，不发准备凭证。启用 IPv6 时须登记本站可用的节点 IPv6 入口；新备站同时监听 HTTP／HTTPS 的 IPv6 端口。具备准备凭证仍需完成实际 HTTP-01 和 HTTPS 校验。
- `POST /sites/{site}/provision-preflight` 核对可用空间、原生 Nginx、域名冲突；选择 MySQL 时也查询实际 MySQL，检查目标库和独立账号是否已存在。预检凭证两分钟内有效，绑定节点、机器身份、站点、精确请求参数及 Nginx／MySQL 资源修订。该凭证不代表公网 DNS、TLS 或发布就绪。
- `PUT /sites/{site}/provisions/{request}` 使用相同参数及 `preflight_token`，在一笔事务内登记站点、按需配库、请求、任务及审计。只接受站点名称、域名、预估字节和获准的 MySQL 实例。库名、账号和目录由服务端推导，密码由服务端生成。不会接收任意路径、SQL、Shell、证书内容或 Nginx 配置。
- `GET /sites/{site}/provisions/{request}` 查询原任务及资源版本。`succeeded` 表示本机站点已准备且停用，候选首页仍返回 403。相同请求不再建站或建库；同一请求改站点或参数返回冲突。回执不含本机路径、凭据或原始任务日志。人工改动资源版本后，历史成功回执保留并标记需核对。
- `POST …/resume` 仅在任务中断且从未领取时重新排入**原任务**，会重新核对授权、原资源版本和队列冲突。`POST …/reconcile` 只读核对已经领取的无 MySQL 任务：须证明执行器持久记录、Nginx 配置摘要、线上修订标记及停用状态一致，才能补写原任务成功回执。缺少证明、配置漂移或涉及 MySQL 的中断留待人工核对。两个请求均不接受请求体。

## 首次 HTTP-01 证书

节点运维明确启用 `enable_prepared_certificates`、填写 `managed_acme_contact` 并确认 ACME 条款，登记允许的入口地址。机器身份同时需要 `site.certificate.issue`、`site.provision`、本站归属和域名授权。范围仅限同一身份创建、尚未安装证书的停用站点；已经上线或通过管理员纳管的现有站点不能沿用这个接口。CA 由执行器选用，客户端不能提交邮箱、CA、密钥、证书或探针目标。

- `PUT /sites/{site}/certificates/{request}` 接收当前 `resource_version`。队列核对原准备修订、目标域名 DNS、停用入口和真实 HTTP-01 目录，再联系 CA。重复提交返回原任务。确认未向 CA 申请的 DNS 或 HTTP-01 失败标记为可继续，修复后复用原请求。
- `GET /sites/{site}/certificates/{request}` 查询原回执。只有 `ready` 表示实际 HTTPS 的证书链、指纹和停用页面经重新核对。此操作推进准备修订，不激活发布。上线后旧证书任务回执显示为 `superseded`。
- `POST …/cancel` 取消尚未领取的证书任务。同一请求重复取消返回原回执；已领取任务即使重新入队也须核对，不能当成尚未执行。
- `POST …/continue` 续接原中断任务或明确在下单前失败的准备任务。已记录 ACME 申请但无法确认结果时，不重复下单。只有本请求已保存的匹配证书和入口日志能继续安装、核验或补写回执。未知结果阻止另一个请求抢占；人工修改的入口不会被自动覆盖。

已用无外网的 Linux 容器、Pebble 测试 CA 和真实 Nginx 验证 HTTP-01、HTTPS 403、同请求重试、撤权和 CA 下线后续接。执行器在 HTTPS 验证后、保存状态前退出，再用原任务核验并完成；同一套流程继续验证首次发布、增量和回滚。`OPSVIEW_SAAS_SYSTEMD_ACME=1 OPSVIEW_SAAS_SYSTEMD_FULL=1 bash scripts/test-saas-systemd-linux.sh`。公网首次签发另已在独立节点通过 Let’s Encrypt HTTP-01 验证；首次签发不等同于公网自动续期验证。

## 发布包接收

运维在隔离节点将 `enable_release_inbox` 设为 `true` 后，才开放接收和本机预检。机器身份按动作使用 `release.preflight`、`release.read`、`release.write`、`release.cancel`，并在 `release_sites` 明确列出可操作的 SaaS 内部站点 ID。或单独开启 `release_owned_sites`，只允许该身份对自己仍获授权、已准备且修订未改变的站点读、写和取消私有包。后者不授予测试激活或正式发布权限。每个请求需带预期的 `SaaS-Node-ID`。凭证轮换时，沿用原 `principal` 才能核对已受理请求；不同身份即便同站授权也不能读取对方回执。

- `POST /sites/{site}/release-preflight` 只检查 Linux、节点磁盘、已登记域名冲突、原生 Nginx 配置和运行中的本地健康修订。始终标记 DNS、证书、站点纳管和激活待核对。不会访问参数给出的公网域名、写入站点、分配容量或签发预检凭证。
- `PUT /sites/{site}/uploads/{request}` 将请求与发布清单绑定。同一清单查询原结果；改包被拒绝。按 SHA-256 查询缺失字节，单块最多 1 MiB。提交块时给出确切偏移和块摘要；中断后先读取远端偏移。同一站点和机器身份可复用已校验且仍在暂存的同摘要文件；新包仍做完整校验，取消旧包不会移除新包使用的文件。
- `POST …/verify` 逐个核验文件的大小和完整摘要。错误文件重新传输，其他已收文件保留。`verified` 只表示私有包收齐。节点不会返回包内容，也不会建立 Nginx 站点或切换线上版本。
- `DELETE …/uploads/{request}` 保留取消墓碑，移除该请求的暂存文件；中断可重做原取消。节点按请求、发布包、文件、身份和总体占用限制资源，拒绝超过限额的接收。`--data/saas-release-inbox` 是私有目录，必须由一个集成进程独占；不能映射到 Web 根目录或同步到前台。回执和占用不因面板重启自动释放。

## 受管站点候选校验

Linux 节点启用发布包接收和 `enable_static_candidate`，再为需要校验的身份授予 `release.candidate`。只允许当前手动纳管的站点，或本站身份已准备且资源版本仍一致的机器建站。需要与上传沿用同一机器身份；不使用测试激活权限。

- `PUT /sites/{site}/candidates/{request}` 提交 `resource_version`、`upload_request_id` 和 `manifest_sha256`。将请求绑定到当前站点及 Nginx 配置摘要、已核验的发布包。校验读取独立副本并核对全部文件摘要，再使用独立的 Nginx 进程及私有 Unix socket 核对 PC／手机首页和代表性的公开资源。正式 Nginx 不加载候选配置，原入口和发布版本不变。
- `GET /sites/{site}/candidates/{request}` 只查原请求。纯静态包验证通过为 `static_verified`；带动态定义且经过私有 Nginx 的动态探针验证后为 `runtime_verified`。中断或候选检查未通过时可查到 `pending_verification`，以相同请求和参数再次尝试。配置漂移、资源更新、归属撤销或参数不一致不会覆盖原请求及线上配置。候选文件和回执在执行器的私有目录，受站点版本和请求数量上限约束。
- 两种回执均仅是候选环境结果。正式发布还要在目标入口核对 DNS、TLS、已安装的本站服务和线上基线，再取得独立的正式生效回执。

传输清单 `schema: 1` 沿用原静态包格式；`schema: 2` 还需 `runtime: {"sha256":"…","size":123}`。动态定义使用相同分块接口传输，最多 8 MiB，物理隔离于普通文件且不参与跨包复用，不能通过静态 URL 读取。候选只接受绑定当前内部站点 ID 和包的发布 ID 的定义：

- 根字段为 `schema: 1`、`site_id`、`release_id` 及可选 `forms`、`counters`、`search`。留言定义按 `表单类型:表单编号` 键保存，严格检查已支持的字段。计数按文档 ID 绑定双端页面 URL 和基准数值。搜索保留默认及启用语言的已发布双端索引、结果模板、分页规则和语言首页。非法字段、其他站点的定义或指向不存在页面的动态引用均拒绝。
- 临时候选使用独立 SQLite，核对验证码、计数和电脑／手机搜索。访问策略、证书、同步身份仍由节点登记，不进入发布包。仅用于检查的验证码数据不写进本站长期数据库。现有回环测试切换不接收带动态定义的包。
- 在站点服务本地存储中，验证码按访问者、IP、表单和发布版本绑定；留言字段、定义快照、访客回执及待同步索引同事务提交。重复提交核对原结果；同步确认必须匹配站点、留言 ID 和字节摘要，只移除待同步标记。计数和搜索限流状态也在发布目录之外，切换内容版本不覆盖这些数据。节点补传由专用 systemd 服务读取待同步记录，详情见「留言补传客户端」。

## 独立运行与正式 HTTPS 激活

发行包包含 `opsview-saas-site`。执行器从已核验的候选副本安装只读版本，登记静态路由和动态定义的摘要，通过本站低权限系统账号运行。不同版本共享本站 SQLite 数据目录，各有独立的 service 和 Unix socket。状态库不在 Nginx 根目录中。Nginx 仅能连接获准的本站 socket，访问策略不依赖 OpsView 面板进程、执行器心跳或 SaaS 在线。

正常 HTTPS 入口通过该 socket 核对静态请求的启用、内容权限、期限及维护状态，静态文件字节由 Nginx 提供。Nginx 使用本站登记的 Host 和实际访问 IP 转发动态请求，屏蔽内部控制地址。HTTP 入口只服务本站 HTTP-01 挑战，可按登记配置跳转到 HTTPS。核对时要求 DNS 的所有 A／AAAA 记录位于节点运维批准的地址集合，检查证书链、域名、期限和私钥是否匹配，并对指定地址执行证书摘要及静态版本探测。

切换先把准确的原／目标配置及请求回执保存到本站私有区，再替换站点自己的 Nginx 入口。只有实际入口确认目标版本才写入生效记录。候选失败或未提交生效时取消，核对后恢复旧入口；执行器突然退出时，使用原请求查状态并继续。若新入口已生效，核验后补写回执；若已进入回退，只继续回退步骤。

Linux 节点须同时开启发布包接收、候选校验和 `enable_managed_activation`，并登记 `managed_ingress_addresses`。机器名单须授予 `release.activate`。本站须已明确纳管或由同一机器身份准备；首次激活只接受已经装好证书、仍停用的站点。机器创建的停用站点可使用首次证书接口，也可由节点管理员在停用时通过现有面板导入证书或申请 HTTP-01；使用更新后的资源版本做候选校验。接口不接收探针目标、域名、证书、目录或 Nginx 配置。当前正式执行器接收单主域名和原生 Nginx 80/443，要求 `auth_request` 模块。

- `PUT /sites/{site}/activations/{request}` 接收 `resource_version` 和正式切换依赖的 `candidate_request_id`、`manifest_sha256`；更新同时提交 `expected_active_revision`。回滚改为提交 `expected_active_revision`、`rollback_to_revision` 和 `resource_version`。相同请求返回同一任务，变更参数或已发生漂移时拒绝推进。
- `GET /sites/{site}/activations/{request}` 核对原任务。只有 `active` 表示清单及实际 HTTPS 入口一致；`recorded` 只是面板记录，`superseded` 表示已被新版本替换，`reconcile` 表示现场仍待核对。SaaS 应同时匹配请求 ID、站点、节点和清单摘要。
- `POST …/cancel` 只取消未领取的排队任务，保留请求和回执；正在运行、已领取或已完成的任务不能通过此接口终止。
- `POST …/continue` 仅续接原中断任务，不使用新的任务 ID，也不替换机器身份或线上基线。重复 `PUT` 不会重启任务。
- `GET /sites/{site}/versions` 按资源版本倒序列出同一身份的本站已提交回执，每页最多 25 条。继续时将 `next_before_resource_version` 写入 `SaaS-Version-Before` 请求头。历史列表不会判断哪个版本正在提供服务，须查原激活请求。
- `GET …/diff/{base}` 比较本站已提交的两个修订，按电脑／手机页面与公开资源分别返回新增、变化、移除及不变数量，并报告动态定义字节是否变化。只读历史清单，不把差异结果当作当前线上状态。

已在隔离 Linux 上通过真实 mTLS、Nginx 和 systemd 验证首次上线、增量、回滚及执行器在回执前退出后核对。使用 `docker build -f scripts/site-runtime.Dockerfile --build-arg SAAS_NGINX_PACKAGE=nginx -t opsview-managed-runtime:acceptance .` 构建联合验收镜像，再运行 `OPSVIEW_SAAS_SYSTEMD_FULL=1 bash scripts/test-saas-systemd-linux.sh`。脚本使用不连接外网的容器、专用测试 CA 和容器内地址；单独的 Nginx 1.28 回归使用 `bash scripts/test-saas-integration-linux.sh`。SaaS 隔离发布队列已用两个 Linux 节点和真实 MySQL 验证；另在获授权的远端主机通过仅环回的独立实例、测试 CA 及 SSH 转发复验首发、增量和回滚。公网入口的 DNS 和公开证书仍待复验。

## 单站启停和维护

正式激活能力之外，节点需显式设置 `enable_site_policy`。机器读取当前策略使用 `site.policy.read`；提交、按原请求查询和继续使用 `site.policy.write`。均只允许访问明确纳管或由同一机器预备、已安装完整发布的站点。

- `GET /sites/{site}/policy` 核对当前策略及实际入口，返回独立的 `policy_version`、当前 `installed_revision`、配置模式和实际模式。访问期限到达后实际模式可为 `expired`。存在未决任务或配置漂移时要求核对。
- `PUT /sites/{site}/policy-requests/{request}` 提交 `resource_version`、`installed_revision`、当前 `policy_version` 和 `mode`（`enabled`、`disabled`、`maintenance`）。重复提交相同参数返回原任务。停用和维护不清除域名、证书、已发布版本、留言或计数，也不改变访问期限。
- `GET /sites/{site}/policy-requests/{request}` 查询原回执。`applied` 表示已核验当前策略，`superseded` 表示已被更新策略替换。执行中断或结果不明时用 `POST /sites/{site}/policy-requests/{request}/continue` 核对同一任务。未决策略期间冻结同站发布切换；停用或维护的发布不报告为在线。
- 切换前持久记录原、新策略摘要；原子替换本站策略文件。Nginx 的静态入口和本站动态服务都检查该文件，在面板进程离线时继续生效。成功以实际 HTTPS 页面和本站私有诊断回执为准，而非任务已领取或文件已写入。

## 运行中的 ACME 证书续期

节点显式开启 `enable_certificate_renewal`，同时配置正式发布、ACME 联系地址和条款确认。机器身份需授予 `site.certificate.renew` 及本站纳管权限。当前版本要求本站已有通过核验的线上发布和仍有效的 ACME 证书；不接收新域名、证书文件、密钥、CA 或其他目的地址。

- `PUT /sites/{site}/certificate-renewals/{request}` 接收 `resource_version`、`installed_revision` 和 `expected_certificate_sha256`。当前证书指纹取自本站健康报告，任务提交后只返回原请求识别信息。未知结果不得更换请求或自动发起新订单。
- `GET /sites/{site}/certificate-renewals/{request}` 核对原任务。`ready` 要求当前实际 HTTPS 仍使用该证书；新证书已替换旧续期时返回 `superseded`。续期不修改发布修订、站点访问期限或访问策略。
- 通过 `POST …/continue` 可在原请求上核对和继续。仅未领取时允许 `POST …/cancel`。申请前持久记录基线，核验 DNS、HTTP-01、线上入口；安装时原子交换同站的证书与私钥目录。切换后在节点批准的 IPv4／IPv6 重新核验 HTTPS 和当前页面。失败回退到原证书；无法核对时保留现场，并阻止同站的发布与访问策略任务。

隔离 Linux 测试使用真实 Nginx、systemd 和 Pebble，验证机器续期、错误基线、执行器退出及 CA 离线后续接；Nginx 独立用例验证候选失败恢复原证书和配置漂移拒绝。通过 `enable_automatic_certificate_renewal` 可让本站调度器按有效期执行续期。调度器先核对本站归属和当前证书，从一个已知证书签发的任务在同日合并；原任务未决时不会另开订单。机器可用 `GET /sites/{site}/certificate-renewals` 查询最新原请求。已过期或已不足以安全回退的证书需要另走恢复流程。公网 CA 验收尚未完成。

## 隔离测试切换

仅在隔离实例设置 `local_test_ingress`（`nginx_id` 和高位 `port`），并给测试身份、测试站点授予 `release.test_activate`。执行器只安装回环绑定和固定的 `.s.invalid` 测试域名；接口不接收公网域名、服务器目录及自定义 Nginx 配置。

- `PUT /sites/{site}/test-activations/{request}` 将请求绑定到当前修订及已验证的包，或者绑定到允许回滚的历史修订。隔离工作区逐文件校验，先探测候选版，再切换回环入口，最后探测实际生效修订并写回执。
- `GET /sites/{site}/test-activations/{request}` 查询原请求。写回执前退出时保留日志，客户端用原请求和原参数核对；如果入口已生效，核验后补记回执。发现漂移或不同请求时，不覆盖现场。候选探测失败保留旧版。
- 为隔离测试限制可用的路由格式、文件类型和历史版本数。此接口及 `release.test_activate` 不提供公网激活能力，不用于 SaaS 的容量判定或正式发布队列。

本地回归命令：先准备 Docker 镜像 `nginx:1.28.0-bookworm`，再运行 `bash scripts/test-saas-integration-linux.sh`。脚本只在一次性无外部网络的容器中使用临时目录和端口。


## 运行中的证书导入

在正式激活已开启的节点上，可独立配置 `enable_certificate_import`。机器身份必须具有 `site.certificate.import` 及本站的纳管授权。接口只操作单一已登记的主域名和已发布站；原证书须仍可用，以便现场回退。导入不调用 ACME，也不需要配置 ACME 联系方式。

- `PUT /sites/{site}/certificate-imports/{request}` 提交 `resource_version`、`installed_revision`、`expected_certificate_sha256`、`certificate_chain_pem` 和 `private_key_pem`。证书链按叶证书优先排列，只接受一把匹配的未加密 PEM 私钥。执行器用节点信任库核验主域名、证书链和有效期。相同请求必须使用相同版本和原始 PEM 字节；导入的叶证书须不同于当前证书。
- `GET /sites/{site}/certificate-imports/{request}` 查询脱敏回执。重新核验实际 HTTPS、当前发布与指纹后才会返回 `ready`。`CERTIFICATE_IMPORT_INVALID` 表示导入材料未通过检查，线上入口未改动。只允许取消未领取任务；原任务中断后通过 `POST …/continue` 核对，不用再次提交私钥。
- PEM 输入仅在任务未结清时由面板加密保存，从私有执行通道交付给本站执行器；任务、审计、回执和日志均不包含 PEM。切换时私钥只写到受管私有目录，旧配对按原切换日志保留供核对和回退。完成、确认失败或取消后清除任务中的加密输入。证书来源在健康结果显示为 `uploaded`，不会被自动续期调度器当作 ACME 证书。

隔离双栈 Nginx 实测在 CA 离线时导入另一信任链的证书。拒绝私钥不匹配、域名不符和证书字段夹带私钥；导入在入口验证后、回执前中断时可按原任务继续，不改变 Nginx 虚拟主机、发布修订和电脑／手机产物。证书已过期时的恢复仍是独立流程。


## 本站专属数据库查询

节点明确配置 `enable_dedicated_database_read`。机器身份需要 `site.database.read`、同站的 `site.provision` 和该 MySQL 实例的授权。接口核对成功建站的原回执、原关联、当前站点设置及数据库绑定；手工纳管并不会自动授权其数据库。

- `GET /sites/{site}/database` 查看专属库的名称、MySQL 实例和资源修订。任何关联漂移返回 `DATABASE_BINDING_CHANGED`；未分配、非本站或不在授权实例内返回 `DATABASE_NOT_FOUND`。
- `GET /sites/{site}/database/health` 使用本站专属账号连接已登记的本机实例，执行固定的只读查询核对实际 schema 和账号。账号不能连接时返回 `connection: unavailable`，修复后恢复 `verified`，并返回核实后的 `privilege`（`admin`、`readwrite` 或 `readonly`）。响应不包含账号、密码、主机端口、原生异常或 SQL 输出，不接受自定义查询或目标。

已在隔离 MySQL 8.4.8 用独立 mTLS 客户端验证登记、真实连接、账号锁定及解锁、撤权、错误实例和改动关联后的拒绝。
新建本站数据库时以实例实际的 `partial_revokes` 设置构造精确库名授权，不允许同名变体借库名的下划线匹配。连接检查同时从实际 MySQL 授权核对本站账号只拥有本站库的权限；发现全局权限、其他授权或非精确授权会报告绑定待核对。原有受管数据库不会由只读检查自动改权。

节点可另开 `enable_dedicated_database_notes` 并授予 `site.database.note`。使用 `PUT /sites/{site}/database/note-requests/{request}` 提交当前 `resource_version` 和 `note`（可传空值清除、最长 1000 字节）。备注、递增修订、审计及原请求回执在同一事务内提交；可通过同路径的 `GET` 核对原请求。重复提交只返回原回执；改参数、旧版本和数据库任务占用均会拒绝。此项只修改面板登记，无需在 MySQL 中执行 DDL。

### 专属 MySQL 调权

节点开启 `enable_dedicated_database_grants` 后，机器另需 `site.database.grant` 权限。使用 `PUT /sites/{site}/database/grant-requests/{request}` 提交 `resource_version`、`expected_privilege` 和 `privilege`。权限只接受 `readonly`、`readwrite`、`admin`，不得自定义 SQL、账号或库名。执行器核对确切的库级权限和原实例授权，通过后才提升数据库修订；成功回执描述该次变更，通过 `/database/health` 核对现场。

同路径的 `GET` 返回原回执。未领取任务可用 `POST …/cancel` 取消；中断用 `POST …/continue` 核对并继续。MySQL 撤销和授予权限分开执行，期间连接的读写权限可能暂失。若中断，执行器根据本站私有日志和实际权限继续原请求；发现其他授权、授权模式或绑定变化时保留现场。未决期间禁止同库其他变更。


### 专属 MySQL 改密

在节点开启 `enable_dedicated_database_rotation` 并单独授予 `site.database.rotate`。使用 `PUT /sites/{site}/database/rotation-requests/{request}` 提交当前 `resource_version`。节点为原请求生成一份随机密码，不接受客户端传入密码，也不回传账号或新旧密码。只允许专属账号和本站库级授权。运行中的客户端应协调连接切换；旧密码在完成后无效。

通过同路径的 `GET` 检查回执。未领取前可以 `POST …/cancel`，中断后使用 `POST …/continue`。执行器先记录本站连接、实际账号指纹和原请求，只有新密码能连接、旧密码被拒绝且授权未变，才提交本站凭据与回执。原账号被锁定、具有额外认证模式、旧密码已被替换或原请求现场出现漂移时，不覆盖配置。任务事件和载荷不包含密码；成功、未触及 MySQL 的确定失败或未领取取消后，清除独立加密的待用密码。

已在隔离 MySQL 8.4.8 通过真实双向 TLS 验证原任务继续、任务去重和密码不出节点。


### 专属 MySQL 备份

节点开启 `enable_dedicated_database_backup`，授予 `site.database.backup`。使用 `PUT /sites/{site}/database/backup-requests/{request}` 提交当前 `resource_version`。复用节点数据库逻辑导出和加密备份，不接受存储目录、文件名、SQL 或连接信息。备份留在节点私有目录，成功回执包含 SHA-256、字节数和创建时间，不返回路径或备份内容，也不提高数据库资源修订。

同路径的 `GET` 查原回执。未领取可 `POST …/cancel`；中断可 `POST …/continue`。已有完整归档时按原任务和本站绑定核验归档，不重复导出。若只有未完成的私有文件，继续原任务可重新导出；任何已登记归档的错误只报告待核对，不覆盖。恢复前必须重新核对归档完整性。已用现有节点恢复执行器在隔离 MySQL 中实际恢复这类归档，并和源库后续修改对照。

### 专属 MySQL 回收

OpenAPI 1.15.0、面板 SQLite schema 17。节点独立设置 `enable_dedicated_database_recycle`，客户端需要 `site.database.recycle`、`site.database.read`、已纳管的站点与 MySQL 实例。仅支持本机 MySQL 8.4 和已经通过受管发布、明确停用的本站。该能力默认关闭；同站恢复使用独立权限。永久清理与迁库另需独立授权。

- 用 `POST /sites/{site}/database/recycle-requests/{request}/preflight` 提交数据库 `resource_version` 及 `stopped_site`（站点修订、访问策略修订、已安装版本和 `mode: disabled`）。核对实际 HTTPS 和动态服务均已停用、专属库与账号、授予权限、连接及可验证的 InnoDB 表。凭证短期有效，绑定原请求和基线。
- 用 `PUT /sites/{site}/database/recycle-requests/{request}` 提交原参数与 `preflight_token`。凭证和入队同事务。回收锁定本站的专属账号，不接受活动连接或共享对象。加密归档解密时直接流入隔离库的临时专属账号，不写明文中间文件；核对空值、数据摘要、表定义和自增设置。校验备份和实际停用状态后才删除在线库；保留账号、私有备份和原站归属。对外只返回归档摘要、大小及时间。
- `GET` 查原回执，`POST …/cancel` 只取消未领取任务，`POST …/continue` 只核对原来的中断任务。回收未决以及库已回收时，本站写入、发布、访问策略和普通清理受限。MySQL 删除结果不明时，不再次删除任何同名库。节点盘点不重新分配此库名；恢复和清理不通过通用归档入口。

本地验收：`OPSVIEW_SAAS_SYSTEMD_FULL=1 OPSVIEW_SAAS_SYSTEMD_MYSQL=1 bash scripts/test-saas-systemd-linux.sh`。MySQL 和 Nginx/systemd 仅在同一个隔离网络命名空间内运行，回收后发生真实进程退出，原请求继续并核对成功；另一站的 MySQL 账号和数据可用。


### 专属 MySQL 同站恢复

OpenAPI 1.16.0。节点使用 `enable_dedicated_database_restore` 独立开启，客户端须持有 `site.database.restore`、`site.database.read` 及本站、原 MySQL 实例的纳管权限。恢复只能使用本站**当前回收任务**的私有归档。目标库名、实例、账号和密码沿用原绑定。

- `PUT /sites/{site}/database/restore-requests/{request}` 接收回收后的 `resource_version`、停用入口的 `stopped_site`、`recycle_request_id` 和原回执的 `archive_sha256`。恢复使用新的请求编号；重复提交相同参数返回原任务，修改参数返回冲突。未领取可 `POST …/cancel`；中断用 `GET` 查原回执，随后 `POST …/continue`。
- 执行器验证实际停用入口、MySQL 实例、锁定的专属账号及精确授权。如果原库名已存在且没有本站任务的归属证据，拒绝恢复。原备份解密流入私有隔离库，确认定义、行摘要及自增值与回收时一致后，原子迁入目标；按两边的实际表身份和标记核对未知结果。
- 在目标再次核验通过后才解锁原账号。成功回执递增数据库版本并恢复连接检查，原回收回执和加密归档仍保留。站点保持停用，需另行启用。如果中断发生在创建目标库与写入所有权标记之间，缺乏归属证据时需运维核对现场；执行器不会接管或删除无标记的目标库。

### 专属 MySQL 永久清理

OpenAPI 1.17.0。默认关闭，节点设置 `enable_dedicated_database_purge`，机器身份须另获 `site.database.purge` 及本站、原 MySQL 实例的权限。回收或恢复权限不隐含清理权限。

- `POST /sites/{site}/database/purge-requests/{request}/preflight` 接收与恢复相同的原回收请求、归档摘要、数据库修订和停用站点基线。确认实际入口停用、在线库已回收、专属账号处于锁定且无共享引用、私有归档与回执一致后，回显将移除的账号和归档类型、归档摘要、大小、时间，以及两分钟内有效的确认凭证。
- 同路径 `PUT` 加 `preflight_token` 确认；凭证与任务同事务消费。重复提交原参数返回原任务。用 `GET` 核对原请求，`POST …/continue` 续接中断任务；仅未领取的任务可 `POST …/cancel`。
- 删除前再次核对实际状态。结果不明时只观察原实例上的账号与归档；同名替代账号、变化的归档或额外文件保留，不重新执行未知结果的账号删除。只移除当前回收归档和对应清单，其他备份及历史回执保留。保留已清理的本站绑定以避免重复使用；原密码从当前运行记录移除，站点继续停用。历史回执中的备份摘要说明了当时的归档，能否恢复须同时查看清理回执。 已核对当前版本对应的成功清理回执时，专属库查询返回 `DATABASE_NOT_FOUND`；无法核对的记录仍报告冲突。

### 专属 MySQL 迁库

OpenAPI 1.18.0，面板 SQLite schema 18。节点通过 `enable_dedicated_database_migration` 单独开启，默认关闭。机器身份需要 `site.database.migrate`、专属库读取权限及本站和源、目标实例的授权。本轮支持受管 MySQL 8.4 的跨实例迁库与同实例换库名。

- `POST /sites/{site}/database/migration-requests/{request}/preflight`：提交当前数据库修订、`stopped_site`、`target_instance_id`、`target_instance_version` 和可选 `target_label`。库名由节点从本站标识派生，可加最多 16 个小写字母或数字作为区别。同实例必须选不同库名；不同登记指向同一个 MySQL 进程时拒绝迁库。
- 同路径 `PUT` 加 `preflight_token` 确认。一次性凭证与原请求、实际停用入口、两端实例及源数据基线绑定；任务与预留同事务登记。用 `GET` 查原请求，`POST …/continue` 续接；未领取时才允许 `POST …/cancel`。
- 执行器停写、生成并核验加密备份，隔离恢复和对账后才切换专属绑定。与原任务一致的表身份、库名和账号归属才可续接。成功后原数据库资源 ID 保留，修订加一，目标账号经实际连接核验，站点保持停用。旧库和锁定账号仍保留，迁移归档不对机器 API 公开。回收或永久清理当前目标库不会清除迁移源。旧库须使用独立的迁移源清理权限。


### 迁移源库独立清理

OpenAPI 1.19.0，面板 SQLite schema 19。节点通过 `enable_dedicated_database_migration_cleanup` 单独开启，默认关闭。机器身份须获 `site.database.migration.cleanup`、本站、源实例和当前实例权限。迁移、目标库回收及永久清理权限不隐含此权限。

- `POST /sites/{site}/database/migration-cleanup-requests/{request}/preflight` 提交当前数据库修订、`stopped_site`、原迁移 `migration_request_id`、原归档 `archive_sha256`。预检回显确切源库、两个实例和保留的加密备份；同路径 `PUT` 加一次性 `preflight_token`。站点、源实例和当前实例在任务未决期间保留。用 `GET` 核对、`POST …/continue` 续接原任务；仅未领取可取消。
- 检查实际停用入口、源库原始表身份、数据、锁定账号、授权、活动连接和外部引用，并核验当前库可访问及备份完整。清理前分别记录删库和删账号动作；结果不明只核对实际缺失，同名重建或漂移的资源停在原任务。成功后保留原归档、移交回执及审计；当前库绑定、修订、账号和站点访问策略不变。


## 旧发布修订退役

OpenAPI 1.24.0 支持旧修订退役。节点通过 `enable_release_retirement` 显式启用，并仅授予需要操作的机器身份 `release.retire`。预检核对本站实际 HTTPS、当前线上修订、旧历史修订及资源版本。确认须使用同一请求、参数和三分钟内的确认凭证；并发发布、续期、策略变更、回收或资源登记变化会阻止确认。成功回执可按原请求查询，历史列表标记 `retired_at`。

此操作只撤销旧修订的回滚资格。当前修订以及共享该清单的其他修订不变，不删除安装文件、系统服务或归档，也不释放容量。物理清理须用以下独立流程。

OpenAPI 1.25.0 支持已退役清单的物理清理。节点需另外启用 `enable_release_reclamation`，单独授予 `release.reclaim`。清理由预检绑定本站真实线上修订、候选旧修订、资源版本和完整清单；所有引用该清单的历史修订都须退役，当前线上清单不能清理。执行器只允许当前节点能核对进程身份的受管原生 Nginx。存在其他无法归属的 Nginx 进程时，保留旧版本，先由运维核对。

执行器从实际加载的配置入口检查引用，平滑重载原配置，按 PID 和 Linux 启动时刻确认旧 worker 退出，再复测当前 HTTPS。超时不移动旧版本。只停止并移除已核验的旧版本服务及套接字，将版本和登记原子移入该请求的私有隔离目录，再核对后移除。进程中断仍保留本站任务位，不影响别站，须查原任务并继续。已经领取的任务不能取消。共享留言库、浏览量、历史、证书和备份继续保留；私有上传暂存按原暂存策略处理。

## 编辑站点设置

OpenAPI 1.26.0、面板 SQLite schema 24。节点显式启用 `enable_site_edit`（依赖 `enable_site_policy`），并单独授予 `site.edit`。机器可在本站详情读取编辑基线，通过 `edit-requests/{request}` 提交名称、备注、期限，并按原请求读取或续接。站点设置只推进访问策略版本，不推进线上发布修订，也不改域名、证书、访问模式或运行数据。待首次发布站点继续保持关闭。

已发布站点会核对现有清单、私有策略和实际 HTTPS；期限可设置为已到期，也可清除。原来显式停用或维护的站点仍保留该模式。未知结果保留原任务和名称预留；先检查 `GET`，只有回执允许时才调用 `/continue`。`applied` 表示设置已经登记且通过当前节点入口核对；后续编辑不覆盖原回执。诊断只报告 `site_edit` 动作和状态，不返回备注、期限和执行日志。

### 回收站运行目录缺失

如果本站 `saas-managed/<资源 ID>` 整体缺失，但节点仍保留原证书、本站系统账号、已暂停的版本服务及原回收 410 入口，可以继续走原站点恢复接口。预检核对实际入口和原加密归档，只读返回。恢复任务先在私有目录解密并验证原版发布文件、SQLite 留言及计数，再原子放回缺失目录，按原流程将入口恢复到停用状态。中断续接沿用相同请求，只清理该请求留下且可核对的暂存目录。现存目录不会被覆盖。证书目录、节点登记或原入口一并丢失时，需要运维恢复这些前置资产。

## 解除站点纳管

OpenAPI 1.27.0、面板 SQLite schema 25。节点可单独开启 `enable_site_detach`（依赖 `enable_site_policy`）并授予 `site.detach`。先以资源版本、策略版本和原发布修订调用 `detach-requests/{request}/preflight`，核对实际入口及未决任务。已准备但尚未发布的站点必须能核对原准备回执与停用入口。确认绑定三分钟内的凭证、原请求和同一组参数；解除登记、凭证消耗和审计原子写入。超时先查询原请求，同一提交不会重复登记。

成功后原站入口、发布、证书、数据库、留言和备份继续保留，未完成的站点变更须先核对。旧站从机器列表隐藏，其他机器操作拒绝；原身份仍有 `site.detach` 时可读解除回执。重新开启功能、恢复旧授权或改用其他机器身份均不能自动重新纳管。节点保留该站的运行资源，SaaS 不能仅凭解除回执释放站点名额。


### 可选的专属 MySQL 留言库

OpenAPI 1.28.0 支持为新站显式指定 `message_storage: "mysql"`；省略仍使用 SQLite。它和专属 MySQL 实例一同预检，要求 `enable_mysql_messages` 和 `site.messages.mysql`。只支持批准的本地原生实例。运行账号仅持有本站 DML 权限。留言与待同步记录同事务提交；发布与回滚不会恢复或清空留言库。改密及迁库在核对原凭据后替换私有配置，新的连接自动使用新凭据。暂时不可用时，静态页面仍按本地策略运行，但留言和依赖数据库就绪的发布检查不会报告成功。


## 独立节点的公开资源 CDN

节点运维可为本站启用独立签发。已发布的公开图片、媒体与符合清单的下载可签发；头像、私有原件、未引用文件及无有效发布记录的路径均不得公开。站点入口和候选校验继续使用同一发布清单。候选验证核对本地封存文件，或从本站 CDN 读取实有字节并比对摘要。实际 HTTPS 探针接受严格匹配本站、路径和文件摘要的跳转，不跟随外部 URL。

- 使用独立受保护的发布空间，按 `/saas-delivery/v1/<site_id>/<路径的 SHA-256>/<文件 SHA-256>/<文件名>` 放置经核验的字节。边缘必须在缓存命中前校验签名，OSS Type A 的验证周期设为 60 秒，禁止储存共享的无签名访问地址。
- 节点管理员以原子替换方式安装 `/etc/opsview-saas-cdn/<site_id>.json`，父目录由 root 控制且不可由普通用户写入。文件归 root 所有、组为本站服务 GID，权限 `0640`，不得使用符号链接。内容为 `site_id`、`provider`（`oss` 或 `qiniu`）、`host`、`signing_key` 和 `assets`（原相对站点路径映射到已核验的摘要数组）。不把该文件、共享密钥或凭据写入发布包、备份和任务。
- 签名最多 60 秒且不超过本站有效期。缺配置、摘要未登记或链接已无法签发时，只提供经明确授权随包下发的同一份封存文件；若访问策略不允许，则不签发也不提供文件。纯 CDN 参考项不存在本地回退：签发失败时返回 503，候选或回滚验证失败保留当前线上版本。
- 隔离 Linux 的真实 Nginx 验证了七牛格式的节点签发、异站跳转拒绝、摘要变化时回到封存版本、停用和私有路径拒绝，以及模拟边缘缓存命中后同一签名过期拒绝。阿里云 OSS 和七牛实云未验证。

OpenAPI 1.30.0：有受管候选校验及上传授权的机器身份发现 `release.cdn_assets`。上传清单 schema 3 在共享的公开受管上传项标记 `cdn: true`；只提交相对站点路径、字节数及 SHA-256，摘要不占上传暂存或磁盘。目录、URL、凭据、头像、主题代码和其他非受管路径均不能作为 CDN 引用。schema 1、2 的传输和回执保持兼容。

OpenAPI 1.31.0、面板 SQLite schema 26：可额外授予 `site.provision.abandon`。只有本站未受理任何建站、未解除纳管时，`POST /sites/{site}/provisions/{request}/abandon` 才封存无资源回执，无需请求正文。与建站登记在同一事务边界核对，任一先提交即阻止另一项。封存后同站原请求不可迟到建站，即使更换机器身份；回执只对原封存身份可读，`GET` 可核对失联前是否写入。`404` 或任意错误均不证明无资源，不能用来释放名额。此接口不删除资源、不替代已部署站的回收和恢复。

OpenAPI 1.55.0 新增能力 `release.cdn_versions`：schema 4 的每个 `cdn: true` 项必须有一个 64 位十六进制 `cdn_binding`。同一版本可包含 OSS、七牛和随包提供的本地项。schema 4 未标记 CDN 的项始终从封存文件服务，即使节点还保存旧签发配置。schema 1–3 和历史回滚继续兼容；SaaS 对旧节点只在不需要新 CDN 能力时使用旧格式。

运维按受管入口的内部 `site_id` 和 SaaS CDN 管理显示的版本标识，在节点配置 `/etc/opsview-saas-cdn/<site_id>-<cdn_binding>.json`。目录由 root 管理且组及其他用户不可写，文件不得是链接，所有者为 root、组为本站运行服务组、权限 `0640`。JSON 包含 `site_id`、`binding`、`provider`（`oss` 或 `qiniu`）、`host` 和本站独立的 `signing_key`；可配置精确的 `assets` 或显式授权 `allow_release_references`。签名密钥由运维在节点独立设置，平台共享凭据不能写入节点。候选和切换都核验专属边缘的实际字节，无法核验时不切换上线。旧 `<site_id>.json` 仍用于 schema 3 或历史实例；不要覆盖仍被线上和可回滚版本引用的配置。

如需自动接收该站封存清单的公开引用，站点签发配置可显式设置 `allow_release_references: true`。未启用时仅允许 `assets` 中已登记的路径和摘要。候选、正式激活、回滚、换域安装及重新开放已停用网站前经 HTTPS 校验每份引用的字节数和摘要，不跟随跳转，不在日志输出签名链接。运行时只为当前版本匹配的本站资源签发。清理旧版本不删除 CDN 对象；仍有效的发布和回滚所需对象必须保留。

`OPSVIEW_SAAS_SYSTEMD_FULL=1 OPSVIEW_SAAS_SYSTEMD_ACME=1 OPSVIEW_SAAS_MANAGED_CDN_FIXTURE=1 bash scripts/test-saas-systemd-linux.sh` 使用真实 mTLS 接收、Nginx 和隔离 HTTPS 边缘，验证只传清单引用、坏摘要阻断、按原候选继续、两个方向的回滚，以及重新启用时继续原停用策略。实云仍须另行验证。


### 留言验证码的节点能力

有上传权限的机器身份可发现 `release.form_captcha_optional`。表单定义在发布件中可声明 `captcha_optional: true`，缺省或为 false 时要求验证码。免验证码的挑战不返回图片或位数，但仍签发绑定当前访客、站点、表单及版本的短期令牌；`captcha_required` 明确区分两种模式。新签发的数字验证码为四位。SaaS 对不支持此能力的节点保留历史发布，并拒绝含免验证码表单的新发布。

### 跨节点运行数据交接进度

SQLite 底层已验证从本地一致快照构造私有交接文件，再按源文件大小、SHA-256、格式版本和本站编号核对并重新建库。只保留已提交留言原字节、原表单定义、待补传队列、已接受访客回执和浏览计数。节点账户、证书、Nginx 配置、发布树、尚未完成的验证码以及临时限流状态均不包含。目标已有状态或校验不符均拒绝，不用旧快照覆盖新留言。

跨节点交接应同时保留源站绑定及目标名额。SaaS 必须在远端核实目标实际生效后，才能采用目标实例；旧名额还须等独立源资源退役回执。普通回收、封存及解除纳管均不代表退役。专属 MySQL 需另行交接，不能用 SQLite 副本代替。

### 1.32.0：跨节点恢复的源站封存

节点可单独开启 `enable_site_source_handoff`（缺省关闭），并仅授权指定机器身份使用 `site.handoff.source`。该操作复用原站回收确认、任务和持久互斥，面板 SQLite schema 仍为 26。预检需能核对实际 HTTP/HTTPS 410、原进度和归档；确认绑定已回收站、源资源版本、原发布修订、原归档、目标节点和目标请求。受理后普通恢复被拦截，领取前可取消并回到已回收状态。执行后中断须继续同一任务，不能重选目标。

执行器确认站点运行服务均已停止，核验并停用本站补传服务，再投影实际 SQLite 状态。投影保留原始留言字节、幂等回执、待补传和计数，不带验证码、凭据和站点目录。使用已有节点备份密钥加密，原子提交封存及源站围栏。完成后源资源、域名和容量保留。下载通过双向 TLS 和私有 Unix 接口读取，浏览器面板没有下载入口；文件、摘要或授权失效时流不得完整返回。目标节点暂存与激活使用下文的独立权限。


### 1.34.0：目标暂存及首次激活

面板启动时升级至 SQLite schema 27。节点运维可独立开启 `enable_site_target_handoff_staging`（默认关闭，需要机器备站和正式激活均启用），并为机器身份授权 `site.handoff.target.stage`。节点身份、域名归属和 TLS 一律使用现有配置。使用执行器的本地 `saas-handoff-public-key` 子命令取源节点公钥；从独立可信渠道核对后，在目标执行器根下保存为 `saas-handoff-trust/<源节点ID>.pub`。目录须由 root 持有且权限为 0700，公钥文件为 0600；不可用请求附带的公钥替代。

目标须是从未激活、入口实际停用的 SQLite 备站，已登记证书和资源修订。原签名绑定站点、目标节点、目标请求、原发布清单和私有文件。上传流重建数据库并加密存放在私有目录。目标面板中断后按原请求核对；原留置仍阻止普通上架和面板写入。首次激活同时需要发布和暂存权限，只安装到空状态目录。执行器在原子安装前登记文件身份；中断后核对该文件，绝不覆盖现存数据。只有实际 HTTPS 和已恢复文件均核验通过，才返回带暂存编号的 `active`。暂存回执上的 `activated` 仅为历史，之后不再接受数据上传或重建。

本地回归：`OPSVIEW_SAAS_SYSTEMD_FULL=1 OPSVIEW_SAAS_TARGET_HANDOFF_ONLY=1 bash scripts/test-saas-systemd-linux.sh`。此回归覆盖目标站；它不等同于完成两节点切换或源站退役。

### 1.34.1：DNS 指向目标后继续核对源站封存

源站交接的预检、封存与原请求核对使用运维登记的源节点地址。优先采用回收时保存且仍在允许运维地址范围内的记录，使用原站 Host、HTTPS 证书、回收入口摘要及实际 410 一起证明原入口。普通回收、原节点恢复和目标证书、上线仍要求 DNS 匹配。请求不能提供探针地址。这允许同一域名已指向候选目标时，源节点仍能安全封存及返回原请求。源站容量继续保留。

隔离 Linux 回归将域名解析移出源节点：普通回收查询返回待核对，专用源站交接仍验证双栈 HTTP／HTTPS 410，复验中断续接、补传停用、私有下载及原站恢复保护。

### 1.35.0：目标保持停用，源站按原请求退役

开启目标暂存且具备正式激活权限的机器身份可查询到 `site.handoff.target.restore_disabled`。目标激活必须显式携带 `keep_disabled: true`，并绑定原目标暂存回执及签名中的发布清单。独立 GET 确认实际 HTTPS 入口和恢复的 SQLite 文件后，在 `active` 中返回 `access_mode`。只有 `disabled` 可用于本次交接；后续访问策略单独受理。

源站须另外开启 `enable_site_source_retirement`，授予独立的 `site.handoff.source.retire`，并保留 `site.handoff.source`。授予此权限的编排器有责任通过目标双向 TLS 的原请求 GET 核实修订、激活任务、暂存回执、两个摘要及目标停用策略；源节点不替编排器查询目标。源端持久绑定上述身份与原封存回执，只移除对应的 410 入口并等待旧 worker 退出，不删除本站私有目录、备份或历史。PUT 返回 `recorded`；额外 GET 返回 `retired` 方证明源站退役。中断时继续原绑定，不能用另一个目标替代。

### 1.35.1：核对目标的停用策略修订

首次受理及原请求重放均返回 `target_handoff_receipt_id`。目标节点有发布及访问策略读写权限时，另报告 `site.handoff.target.access_baseline`。对目标恢复任务，独立 GET 校验本机访问策略、实际 HTTPS 及已安装状态后返回 `access_policy_version`。SaaS 保存已完成交接的停用修订，之后的独立启用只认仍匹配的本站入口和策略版本。PUT 受理回执不提供这项证明，结果待核对时不重发激活。

### 专属 MySQL 跨节点：源站封存、目标暂存与留言凭据

面板 SQLite schema 28 新增私有 MySQL 封存证明表。源站任务的内部基线绑定原建站登记、专属库、库修订、源 MySQL 实例和获准的目标 MySQL 实例。结清时保留独立 v2 签名证明；原请求重放只返回待核对，不能降级为 SQLite 封存。执行器只在原回收入口、本站服务和补传进程已停、源库专属账号已锁定时封存，核对两段密文后原子提交。执行器 Unix 通道按该证明传输两个部分；原 SQLite 下载不能读取其中任何一段。

目标收到双段数据后，在私有目录重建 SQLite 状态并以本节点密钥封存两段输入。上传期间只持本站接收锁，接收完成后再次核对停用入口，然后用隔离库验证 MySQL 摘要。重复提交或读回只使用原包和同一数据库留置；包不完整、密文丢失或未完成试恢复均不返回暂存成功。普通首次发布不能绕过私有目标包。目标端实测从隔离库完成原子安装后，可用目标专属账号只读验证原留言架构及归属，再写入该站的运行凭据。此步骤不初始化或修补恢复的数据；已提交的安装回执若缺凭据，后续核对返回失败。普通建站初始化仍走原流程。

本地验收：`OPSVIEW_SAAS_SYSTEMD_FULL=1 OPSVIEW_SAAS_SYSTEMD_MYSQL=1 OPSVIEW_SAAS_MYSQL_HANDOFF_ONLY=1 bash scripts/test-saas-systemd-linux.sh`。用真实 MySQL 8.4.8 核对原请求重试、丢失密文、失效停写围栏、不同机器身份与旧协议的拒绝，以及目标截断包拒绝、已收包的重复读回、安装前数据库仍为空、安装及凭据丢失回读。现有 SQLite 源站回归继续验证真 HTTPS 410、双向 TLS、进程退出、退役及邻站隔离。这一节的夹具验证私有数据和执行器边界；机器接口见下文。

### 专属 MySQL 跨节点：目标空库与封闭状态下的激活

面板 SQLite schema 29 将目标留置与独立数据库资源及修订关联。按原请求准备的库只保留源字符集、排序规则和权限，不初始化留言表。暂存、实际安装、站点生效分别核对。正式激活先核对关闭的 HTTPS，再安装 MySQL 表、绑定本站留言账号、以原子改名安装 SQLite 状态。目标在初始停用策略下重新核对库内容，面板拒绝缺失或不匹配的 MySQL 内容摘要；独立启用后的正常写入不改变原回执。

隔离 Linux 使用两套真实 MySQL 8.4.8、Nginx 和 systemd。验证空库准备、普通发布不可绕过、原站数据与留言架构、目标真实 HTTPS 持续关闭、切换回执已写但激活登记丢失后的同请求续接、停用期间内容漂移拒绝，以及独立启用后正常写入不影响历史回执。另通过 SQLite 目标完整机器流程，验证旧流程仍能恢复和独立启用。目标的机器接口权限与回执见下文。


### 1.36.0：源、目标 MySQL 机器接口

源节点在普通封存和退役开关之外设置 `enable_site_mysql_source_handoff`，授予 `site.handoff.source.mysql`、本站专属库查询权限，并在机器身份的 `mysql_handoff_sources` 逐项登记 `source_mysql_instance_id`、`target_node_id` 和 `target_mysql_instance_id`。同一登记约束预检、任务执行、查询、下载和退役。获准的专属库查询返回 `handoff`，仅含资源编号、留言方式、建库参数和授权目的实例。

目标节点启用 `enable_site_mysql_target_handoff`，独立授予 `site.handoff.mysql.prepare`、已批准 MySQL 实例、目标暂存、发布及访问策略授权。备站输入的 `restore_mysql` 固定源字符集、排序规则和权限，与原目标请求一起持久登记，不提前初始化留言表。目标暂存在 `attestation`（SQLite）和 `mysql_attestation`（v2）中二选一。两段流依次为 SQLite 和 MySQL，只有总长度匹配，且分别验明摘要，才保留。下载响应的 `X-SaaS-State-SHA256` 始终是 SQLite 摘要；v2 另外返回 `X-SaaS-SQLite-State-Bytes`、`X-SaaS-MySQL-State-SHA256`，`Content-Length` 是两段之和。SaaS 和目标都独立验签，且不会接受请求提供的数据库连接信息或可执行输入。

v2 目标首次激活仍须 `keep_disabled: true` 并匹配候选发布的源清单。独立 GET 检查实际停用的 HTTPS、复原的 MySQL 内容、运行状态及访问策略修订。退役请求必须同时回传该 MySQL 内容摘要和停用策略修订；源站再次核对停写围栏、原签名及内容后，只撤下本站入口，保留私有加密档案和已锁定库。PUT 仅表示记录，SaaS 必须另查源站和目标原请求，才能原子换绑及释放源名额。该功能缺省关闭。

目标暂存绑定面板登记的资源修订。首次激活须使用经过核验的同一面板修订检查暂存回执：编辑名称、期限或配置证书后，执行器本机仍可能存有创建时的资源修订。入口配置、停用状态和目标数据库身份仍以执行器实际读回为准。真实 Linux／Nginx 及两套 MySQL 8.4.8 回归覆盖该差异、安装中断、精确核对原请求和独立启用。

用 `OPSVIEW_SAAS_TEST_QUEUE_HANDOFF=mysql` 运行 `scripts/test-saas-two-node-queue.sh` 的 3051 副本整站通过（SaaS 897.77 秒、节点 908.87／908.88 秒）：已回收源端真实退役，目标保持停用；SaaS 最终事务中断时保留两端容量，以原请求复验退役和安装后完成换绑。独立启用、原页面和附件、留言与计数、真实补传去重、迁后发布及回滚均通过。证书用测试 CA，不能作为公网 DNS、公开 HTTP-01 或实云对象存储验收。

### 1.37.0：节点 Nginx 运行检查

已获 `node.read` 的机器身份可在 `GET /node` 加 `SaaS-Include-Node-Health: 1`。独立读取已登记原生 Nginx 的配置、`auth_request` 模块及实际环回入口修订。返回 `nginx_runtime`；无唯一登记实例时不返回，执行器忙则为 `busy`。普通节点清单和原面板保留原行为。检查不接收域名或入口地址，不重载 Nginx，也不验证公网 DNS、站点证书或发布条件。

### 1.38.0：节点证书登记概况

同一读请求还可返回 `certificate_summary`，仅当同一机器身份具备 `site.read`。按现有纳管映射和创建身份检查，排除已回收、已退役或解除纳管的站点，汇总「已过期」「30 天内到期」「超过 30 天」「未登记」和「到期时间待核对」。最多读取 128 个站点登记，超出时返回 `limited`，数字不能当成全节点总数。繁忙和读取失败不提供零值结论。只返回计数，不返回站点、域名、证书材料或私钥；证书当前真实入口、覆盖域名、续期和部署仍查本站接口。

### 1.39.0：受管站次要域名机器接口

启用 `enable_site_domain_aliases` 需要已启用受管主域切换。只有已获 `site.domain.alias`、`site.domain.preflight` 和本站授权的机器身份可调用；续期另需 `site.certificate.renew`。前后域名都受 `domain_change_suffixes` 限制。已发布站通过 `GET /sites/{site}/domain-aliases` 核对入口；`reconcile` 表示仅能返回登记，`partial` 表示存在当前权限不可见的绑定。

公网核验独立检查每条次要域名的 DNS；地址须属于本节点运维配置。即使原节点仍能提供页面，DNS 指向其他节点时也只返回 `reconcile`。移除预检可在已授权的原节点核验原 vhost，不依赖待撤下域名仍解析到原节点；预检不申请证书、不写回执、不释放名称。没有完整授权或原入口配置漂移时仍拒绝。

`/sites/{site}/alias-requests/{request}` 提供只读预检、提交、核对、继续和取消，参数只含本站发布基线、域名、旧绑定版本、跳转设置及可选旧证书指纹。预检不占名，首次提交重新核实。写请求返回持久任务；`recorded` 是完成登记，只有独立 GET 实际核对原发布与绑定后可返回 `active`。更晚的发布或绑定变更用当前列表核对，原请求返回 `superseded`。该 API 只操作本节点，不能搬迁已有次要域名。

真实 Nginx／systemd／Pebble 联合回归经 mTLS 验证预检不占名、DNS 错误、越权和撤权、相同请求重放、配置漂移待核对、版本保留、回收恢复与移除。运行命令：`OPSVIEW_SAAS_SYSTEMD_FULL=1 OPSVIEW_SAAS_SYSTEMD_ACME=1 OPSVIEW_SAAS_TEST_DOMAIN_SWITCH=api-alias OPSVIEW_SAAS_TEST_LOST_TREE=1 bash scripts/test-saas-systemd-linux.sh`。

面板库迁移 30 引入独立的次要域名请求、任务及绑定记录。预检不预留域名。队列受理后，同一请求可核对，已领取的请求中断后必须续接原任务；同一名称删除再添加会使用新的绑定版本。绑定回执与主域的发布版本无关，只有执行器回传实际入口观察结果后才能登记。

隔离 Linux 回归 `bash scripts/test-saas-integration-linux.sh` 使用真实 Nginx、两个受信任的测试证书和独立站点进程。覆盖同一已发布版本的双域名 PC／手机与附件读取、分别跳转、严格同源表单、故障保留旧版本、发布切换、回滚、停用与撤销别名授权。该测试直接安装隔离配置，不代表机器 API 能管理次要域名。

隔离 systemd／Pebble 回归验证了真实 HTTP-01、任务队列和实际 Nginx 切换。签发后进程退出只续接原订单；临时监听不提供网站内容。切换成功但回执未写时，只核对原任务；失败回退已核验的旧入口。修改 HTTP 跳转沿用原证书；撤下后等待旧 worker 退出，已撤下的入口不能被历史回执重新开启。

`OPSVIEW_SAAS_TEST_DOMAIN_SWITCH=alias` 的联合用例从原机器接口上传并发布，核对主域和次要域名的 PC／手机内容、配置漂移、回滚及停用、维护、恢复启用。两个入口共用一个原子替换的 Nginx 文件，主域段摘要不随次要域名变更。主域 HTTP-01 续期验证两边入口，次要域名沿用原证书。入口登记的历史版本也与执行器受保护的版本比对。该用例的次要域名操作直接提交隔离本地队列，用于覆盖精确中断点。迁移 31 保存续期请求的原证书指纹。续期预检只读；续期在已登记的次要入口上使用 HTTP-01，不另开同名 Nginx 入口。只接受到期更晚且指纹不同的证书，保留跳转和主域发布。隔离队列覆盖取消回退，以及原请求登记后尚未向 CA 发起申请、签发完成、入口切换后三处中断。原任务续接时，只有未写入提交标记才发起申请，结果不明只核对该请求。

`OPSVIEW_SAAS_TEST_DOMAIN_SWITCH=api-alias` 的联合用例经现有主域 API 验证换域：签发阶段中断时次要域名继续提供原版本，入口切换后中断仍可在次要域名访问新修订；续接、发布、回滚和主域续期保留次要证书与绑定版本。停用后，本地加密备份验证两个入口及次要域名登记、运行授权的摘要；同一请求重读原归档，次要入口漂移时拒绝封存。同站回收、完整运行目录丢失后的恢复和显式启用也已在该用例通过；跨节点次要域名迁移及 SaaS 管理仍需各自验收。
1.40.0 为回收观察和附加域名列表增加可选证据。完整列表返回 `alias_generation`；按机器授权过滤的列表省略代次。原请求的 `GET` 只有在受保护归档、本站登记和实际 410 入口都一致时才返回 `domains_sha256`。摘要的输入是版本化 JSON（主域、登记代次、按域名排序的条目、绑定版本及 HTTP 跳转），不含地址、证书目录或凭据。它只证明原入口，不能申请目标证书或授权源节点退役。旧 SQLite／MySQL 签名格式保持原字节；当前目标接口拒绝需要附加域名的封存。

### 1.41.0–1.42.0：跨节点附加域名只读核对

1.41.0 的 `POST /sites/{site}/target-handoffs/{request}/domain-preflight` 由 `enable_handoff_domain_preflight` 独立开启。已获建站、目标暂存、域名核对、发布和发证授权的机器身份可检查最多 32 条附加域名。每个名称都需通过授权、目标 DNS、原生 Nginx 和本机登记冲突检查。响应绑定目标站和原请求、源归档及发布摘要、完整名单及 Nginx 修订；`domain_preflight_verified` 只说明读取检查通过，不占名、不发证、不产生备站令牌。

1.42.0 的 `GET /sites/{site}/recycle-requests/{request}/handoff-domains` 依赖节点已启用源交接及附加域名。机器身份须具备 `site.recycle`、`site.handoff.source`、`site.domain.alias` 和 `site.domain.preflight`，并获准读取完整域名组。回执从原加密归档、原回收记录、现有登记和固定节点地址上的双协议 410 核对得出；只返回原请求、归档和发布摘要、可移交域名及其版本和跳转设置。只读回执不要求域名仍解析到源，也不能代替源封存、目标证书或实际退役。按现有例外固定探测只能使用节点预先批准的原地址，请求不接收地址或证书材料。

面板库 schema 32 增加目标组名预留事务。事务层验证精确请求、站点、源归档、发布、完整域名组和 Nginx 修订，和面板创建、编辑、主域切换及附加域名写入共用冲突检查；原请求重读不改变登记，其他请求不能抢占。预留尚未接入机器写接口，两个只读路由均不会写入它。带附加域名的旧跨节点备站、激活与换绑仍关闭。

隔离 SQLite 验证并发冲突、全组原子性、已占名称、撤权、原请求重放及重启保留；隔离 Linux 的 Nginx／systemd／Pebble 回归在主域和附加域名均切走 DNS 后，验证了原节点实际 410、机器权限、回执摘要和原节点恢复。

### 1.43.0：按原域名摘要封存源状态

节点单独启用 `enable_site_source_domain_seal`，并为原机器身份授权 `site.handoff.source.domains_seal`。只有同时拥有源交接、回收、附加域名和域名预检权限，且授权覆盖原域名组时，源交接接口才接受 `source_domains_sha256`。预检、提交、继续、取消、核对和下载均绑定同次回收和原域名摘要。封存回执将摘要写入 SQLite 或专属 MySQL 签名；无附加域名的原签名字节保持不变。封存后不能走普通源站恢复。此门槛不授权退役。

面板库 schema 33 将经执行器使用固定源节点公钥核验的签名证明与目标组名预留绑定。仅原请求和相同证明可核对该内部预留，公开目标预检仍是只读。该阶段不会创建站点、证书或入口，也不能用作上线、释放名额或源退役证明。

### 1.44.0：目标域名组预留与原请求核对

默认关闭的 `enable_handoff_domain_reservation` 须与目标域名预检同时启用。机器身份另需 `site.handoff.target.domains_reserve`。专属 MySQL 签名仅对已授权的目标实例受理和读回。首次 `PUT /sites/{site}/target-handoffs/{request}/domain-reservation` 提交完整签名和原 Nginx 修订。节点重新核对 DNS、Nginx 和全组占用，再用执行器内固定的源公钥验签并原子占名。读取只返回摘要和原占用登记；不返回源签名、转移数据或 Nginx 配置。

相同签名、参数、Nginx 修订和机器身份可重复 PUT，或 GET 核对原请求。持久预留不依赖后续 DNS 或 Nginx 健康，也不代表目标就绪。撤权不释放名称；schema 34 保留原 MySQL 目标实例供后续重新授权。旧的内部预留仍占名，但没有足够授权凭据供新接口读取。没有目标备站、签证、激活和源退役入口消费这项预留。SaaS 正常发布及恢复队列不调用此接口。

带域名摘要的源封存先读取节点已经登记的签名密钥，再暂停补传或锁定专属库；只读核对不会重建丢失的密钥。

源端真实 MySQL 8.4.8 的多域名封存通过隔离 Nginx／systemd／Pebble 联合回归：原任务续接、完整域名摘要、专属库停写、两段签名传输、双入口 410、普通退役拒绝和邻站正常均已验证。此结果仅覆盖源封存。

### 1.45.0：目标域名组的停用备站

`enable_handoff_domain_preparation` 和 `site.handoff.target.domains_prepare` 在原组名预留之上单独控制。用原签名向 `/sites/{site}/target-handoffs/{request}/domain-preparation` 提交 PUT，查询 GET；POST `/resume` 或 `/reconcile` 都提交原签名。首次受理复核全组授权、DNS、Nginx 修订和固定源公钥；专属空库参数只取原签名。面板库 schema 35 记录同一备站任务、原证明摘要及写入阶段。未越过下一步写入边界可以续接；结果不明先只读核对原空库或 Nginx 停用入口。不能确认的资源、名称及回执继续保留。

成功仅表示主域 HTTP 入口保持关闭，可读取任务并复查原域名预留。附加域名未建入口，普通建站、证书、激活及面板写入不能接管；此回执不用于迁移完成、切换 SaaS 绑定或释放名额。

### 1.46.0：按域名暂存目标证书

`enable_handoff_domain_certificate` 默认关闭，依赖已启用的域名组备站、节点级 HTTP-01 配置和单独的 `site.handoff.target.domains_certify` 授权。对 `/sites/{site}/target-handoffs/{request}/domain-certificates/{domain}` PUT 提交原签名及备站修订，GET 查询原任务；POST `/continue` 只继续该域的原任务。schema 36 为同一预留和域名单独持久登记任务与证书指纹。暂存前执行器再次使用固定源钥核验原证明、停用入口、实际 DNS 和待签域名。临时监听只提供 HTTP-01；进程退出后可在原请求下恢复并清除它，不重开已确认提交的 CA 申请。证书及密钥不会经通用面板文件接口公开，读回只含指纹和到期时间。

`certificate_staged` 仅表示独立叶证书已保存在目标节点私有目录，站点仍保持停用，域名组仍全部预留。此版本未安装整组 HTTPS、未执行源退役或 SaaS 换绑。

整组安装前的内部核对从同一事务读取完整证书回执，按原域名组顺序绑定每个域名、任务、证书指纹及有效期，再由 Unix 执行器读取私有申请记录和当前文件。任何证书缺失、临近到期、被替换或属于另一任务都会使整组核对失败。该内部检查不提供公网就绪回执。

### 1.47.0：原域名组安装停用 HTTPS

在目标备站及证书暂存已启用的节点，为机器身份单独授予 `site.handoff.target.domains_install`。对 `/sites/{site}/target-handoffs/{request}/domain-ingress` PUT 发送原签名、原备站修订及完整证书组摘要；POST `/continue` 只续接原任务。schema 37 持久登记任务、证书组及入口摘要。执行器保持原 HTTP 备站为回退基线，写入私有切换日志，使用一次 Nginx 配置替换。所有签名内域名在节点批准的 DNS 地址上均须返回对应 HTTP 和 HTTPS 停用标记，TLS 核验受信 CA、SNI 和独立的原叶证书。配置漂移拒绝覆盖；核验后中断沿用原已加载配置。GET 只取历史回执，POST `/verify` 才重新核实入口。没有运行版本、访问开放或源节点退役。

### 1.48.0：域名组的私有数据接收

在上述授权之外，`site.handoff.target.domains_stage` 才可访问 `/sites/{site}/target-handoffs/{request}/domain-payload`。PUT 提交原停用入口任务、签名摘要、证书组摘要和入口摘要，复用该受管站的原数据预留。流式 PUT `/payload` 仅接受源签名绑定的相同长度和内容；GET 只查原任务，POST `/reconcile` 核对已接收私有文件。SQLite 使用已有隔离重建及加密封存；专属 MySQL 同时要求独立 MySQL 授权、批准的目标实例和本站原专属空库。旧单域接口看不到该备站，普通发布不能使用这张回执。只有后续独立运行版本安装、整组停用验证和源端退役完成后才可交接。

### 1.49.0：域名组发布包与私有候选校验

新增 `site.handoff.target.domains_release`，依赖域名组数据暂存和常规上传读写、候选权限。在同一 `/sites/{site}/target-handoffs/{request}` 下，`/domain-release` 复用原上传、断点偏移及摘要校验协议，`/domain-candidate` 复用候选请求字段，其中 `upload_request_id` 固定为路径中的原交接请求。服务器只接收原签名绑定的包摘要；绑定摘要对应构建产物，源端的激活修订可以与构建编号不同。暂存数据、证书组、停用入口和资源版本均来自原持久记录。打开及最终校验上传时重新读回停用 HTTPS 和私有数据。取消上传还须拥有 `release.cancel`。

候选校验使用私有 Unix socket、每个域名的已暂存证书和临时 SQLite，探测电脑／手机首页、静态资源及运行接口；不读取访客业务表、不切换正式入口。文件命名空间和执行业务回执独立绑定暂存数据回执；普通上传及激活不可消费。此版本仍使用面板 schema 37。临时 HTTP-01 监听在 Nginx 重载后等待老 worker 退出，避免 CA 命中尚未加载挑战的旧入口。

### 1.50.0：跨节点域名组停用安装

`site.handoff.target.domains_restore` 依赖域名组发布包权限，并继续受原域名范围和 MySQL 授权约束。在原 `/sites/{site}/target-handoffs/{request}/domain-runtime` 上：

- PUT 提交原备站修订、数据暂存回执和包摘要，记录停用安装任务。GET 读取原任务。PUT 重放只返回原任务；中断时 POST `/continue` 才续接同一任务。
- 安装器只取用原签名、已校验的私有候选、原证书组和固定目标数据。它加载真实 Nginx 和独立运行服务，核对每个域名的 HTTPS 停用响应与各自的 HTTP 策略。MySQL 实测恢复并核对源内容摘要。执行器只继续同一入口日志，发现未知改动时保留现场。
- POST `/verify` 重新核对真实入口、落盘证书、本站策略、发布包及恢复状态。GET 的 `installed_disabled` 是历史回执，不能视为刚刚核验。此阶段保留面板备站、名称与数据占位，不能开放访客或操作源站。面板 schema 38 保存任务与停用安装证明。

### 1.51.0：域名组源端退役

目标节点的 `/domain-runtime/verify` 另返回用途为 `opsview:saas:target-domain-runtime-disabled:v1` 的 Ed25519 签名，绑定完整源封存声明、目标安装请求、实际证明和任务编号。两端由运维预先在本地登记签名公钥，源端不会从请求或备份自动导入目标公钥。未过期的完整证明才可提交至原封存请求的 `/domain-retirement`，需另授 `site.handoff.source.domains_retire`。

源执行器以原源封存、源域名组和 MySQL 围栏（若适用）为基准持久记录退役；撤下整组配置并等旧 Nginx worker 退出后才结清。原请求继续时固定原安装证据，允许更新其签名时间。PUT 始终是 `recorded`。GET 不修改配置，重新检查完整入口、固定原地址的实际 HTTP 和 TLS，以及冻结状态。只有 `retired` 返回用途为 `opsview:saas:source-domain-retired:v1` 的新签名。两种签名均以完整用途加 NUL 字节开头，有效五分钟，最多允许十五秒时钟超前。

目标执行器可用原源公钥验证退役签名并重读实际停用安装；这一步只核实主域和附加域名的证书、策略及恢复数据，不解除名称占位，不改变面板登记或开放流量。面板 schema 仍为 38。

### 1.52.0：目标域名组登记

在原目标请求的 `domain-adoption` 提交源站签发的实时退役证明。节点先核对固定源公钥和完整停用安装，再将正式站点、附加域名、证书任务关联及发布版本一并登记。此步骤不开放访问。回执丢失时用同路径 GET 核对，历史结果不证明当前状态。再用 `domain-adoption/verify` 对原登记执行独立的实时停用核验；变更过访问策略或已换版本时拒绝。随后由 SaaS 核对并原子换绑两端名额，开放访问使用独立的访问策略请求。

### 1.53.0–1.54.0：保留访问期限和确认源站专属库

域名组目标预检、名称预留、停用备站、证书和停用入口的请求及回执均绑定 `site_expires_at`。请传入该站原 UTC 期限，保留原精度。目标拒绝缺值、过期和非标准 UTC 表示；原请求重试不能改期限。节点发现提供 `site.handoff.target.domains_site_deadline`。执行器将期限写入停用目标，安装阶段核对真实运行策略，目标登记不修改期限。旧单域请求格式不变。

普通站点详情的 `edit_baseline.expires_at` 继续按已有接口返回 UTC 整秒，用于常规发布；域名组交接回执和运行状态保留原精度。面板及 Linux 验收夹具共用相同的响应逻辑。

原回收请求的 `handoff-domains` 回执增加 `database_binding`：`none` 表示原任务与执行器均确认本站没有专属库；`dedicated` 表示有专属库，须通过独立数据库读取和源／目标实例授权再预留容量。后续封存重复核对实际绑定。面板 schema 仍为 39。

2026-12-04，3051 原主题副本通过 SaaS 两节点整组恢复，分别覆盖纯 SQLite 和两套独立 MySQL。两组都在 SaaS 最终提交中断后续接原请求，核对源端退役与目标停用，独立启用后在主域和附加域名验证 PC／手机、留言补传、普通发布和回滚。运行用例由 SaaS 仓库的 `manifest/dev/check_opsview_domain_handoff.sh` 启动，报告在 `docs/evidence/opsview-deployment/domain-handoff-queue-2026-12-04.md`。

同日为 `scripts/test-saas-integration-linux.sh` 增加真实 Linux 卷空间回归。发布收包在专用 tmpfs 的剩余空间低于保留量时返回 `507 RELEASE_STAGING_FULL`；失败未留下任务回执，邻站已核验回执不变。腾出空间后同一请求可提交、上传并核验。此用例使用正式收包 HTTP 处理器和真实文件系统，mTLS 与实际 Nginx 生效回执继续由各自独立用例验证。

### 隔离环境的指纹绑定

从 v0.1.19 起，标准版全新安装默认启用新版配对界面。已有实例升级时保留原模式，可在面板服务环境中设置 `OPSVIEW_SAAS_BOUND_PAIRING=1` 或 `0`，重启后覆盖配置。配对需要支持新版凭证的 SaaS 平台。进入「面板设置 → SaaS 配置」，添加监听端口和允许的 TCP 来源，并选择是否授权一键配置环境，默认授权。确认后启动该连接的监听并生成有效期 10 分钟的凭证，关闭弹窗后无法再次查看。TCP 转发应保留独立机器 TLS，并按面板实际收到的来源配置允许列表。已有连接编辑时保留已保存的转发地址和网站入口 IP。

在 SaaS 添加子服务器后，核对两端校验码，在 OpsView 确认，再在 SaaS 核对原请求保存。机器凭证续期使用同一私钥。配对完成后，连接和环境分别检测。

OpsView 管理员可在生成或重新生成凭证时勾选「允许此 SaaS 一键配置环境」。SaaS 的子服务器列表可打开「一键配置环境」，查看 Nginx 或 Caddy、SSL、网站入口、部署组件及平台留言通道。任务可关窗后再查。首次发布复核本站 DNS、容量、域名、证书条件及留言通道。

首次配置自动签发时，在 SaaS 子服务器的「一键配置环境」确认 Let’s Encrypt 订户协议。证书申请邮箱沿用 OpsView 常用设置，缺少时可在同一弹窗填写。已保存的协议确认继续生效。已发布站点的数据库与留言存储沿用原登记。

SaaS 停止并删除子服务器后，编辑 OpsView 原连接，点击「重新生成」。旧连接立即失效。在 SaaS「添加子服务器」粘贴凭证，再到 OpsView 编辑确认校验码。SaaS 用原私钥证明身份后恢复节点、站点、名额和发布历史。删除 OpsView 连接会撤销身份并关闭独立监听，现有静态站仍可访问。


### 新版静态站的 SaaS 留言通道

新版静态站的留言、搜索和计数走已登记的 SaaS HTTPS 接收端。平台按本站归属及正在提供的发布版本检查动态请求，并在本站数据库事务提交后确认留言。子服务器继续提供静态内容。历史站点保留原留言路径和按站补传授权。

每条 OpsView 连接配置一次独立的签发 CA 和接收端信任。连接列表显示机器身份 ID。节点运维在 `/etc/opsview/saas-public-issuers/<机器身份 ID>/` 放置以下四个文件。目录归 root，禁止组或其他用户写入。

- `relay.json` 包含 `node_id`、`origin` 和 `server_spki_sha256`。填写 SaaS 端登记的 OpsView 节点 ID、独立双向 TLS 接收端的 HTTPS 根地址和服务端 SPKI 的 SHA-256 小写十六进制摘要数组。
- `relay-ca.pem` 放置验证接收端服务器证书的信任链。
- `client-ca.pem` 和 `client-ca.key` 为该连接的客户端签发 CA。CA 私钥由 root 独占，权限为 `0600`。只将 CA 公共证书交给 SaaS，用于校验本站客户端证书。

SaaS 在独立接收端的受保护 CA 文件中导入该客户端 CA 公共证书，并在允许清单的 `public_issuers` 中登记 CA 证书 DER 的 SHA-256 摘要到节点 ID 的对应关系。通过「一键配置环境」重新检测即可核对通道。OpsView 使用该 CA 为各站单独签发客户端证书，站点进程只可读取自己的凭据。运维应在 CA 或站点客户端证书到期前安排轮换。
