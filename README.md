# jump · SSH 跳板

`jump` 是单实例 SSH 跳板。操作员用系统 OpenSSH 按节点别名直连，节点通过反向 SSH 转发上线。进程使用外置策略、主机密钥和审计文件，可从同一个二进制重新部署。

## 运行

需要 Go 1.26+、cgo、C 编译器、pkg-config 和 libghostty-vt。交互式 Shell 使用 [terminalparser](https://github.com/LeeEirc/terminalparser/tree/d7ea2731c61e) 维护终端画面。固定和临时节点的反向连接、无 PTY 的 SSH exec 和 SCP 不创建虚拟终端。关闭滚动历史，按窗口尺寸分配，最大 512×200。备用屏幕期间跳过输入审计。启用组回放时仍保留可见的终端输出。

以下为 Linux amd64 的构建依赖示例。其他平台请按上游说明准备匹配的原生库。默认静态链接 Ghostty，运行及节点注册无需安装此库。

```sh
vt=$(mktemp -d)
curl -fL 'https://github.com/LeeEirc/terminalparser/releases/download/libghostty-vt/d4ac93a03/libghostty-vt-d4ac93a03-linux-amd64.tar.gz' -o "$vt/vt.tgz"
echo "1c01fb5c5b562812a7a4a0908fe0243da700035feea2a72702062a8e96c38c72  $vt/vt.tgz" | sha256sum -c - || exit 1
tar -xzf "$vt/vt.tgz" -C "$vt"
sed -i "s|^prefix=.*|prefix=$vt|" "$vt"/share/pkgconfig/*.pc
export PKG_CONFIG_PATH="$vt/share/pkgconfig"
export CGO_ENABLED=1
```

启用后台时还需要 Node.js 和 npm 安装锁定版本的 `@api-go/ui`。

```sh
npm ci --ignore-scripts
go build .
mkdir -m 700 runtime
ssh-keygen -t ed25519 -N '' -f runtime/host
ssh-keygen -t ed25519 -N '' -f runtime/target-login
cp config.example.yaml config.local.yaml
cp policy.example.json policy.local.json
./jump -seal-key runtime/host
./jump -seal-key runtime/target-login
htpasswd -nB admin
```

把 `htpasswd` 输出中账号后面的 bcrypt 哈希写入 `adminPasswordHash`。调整 SSH 监听地址以允许试点节点和操作员接入。若系统限制非特权用户绑定 222，给服务用户配置绑定低端口所需的能力。后台可绑定回环地址并由 HTTPS 反向代理提供入口，也可配置 `adminTLSCert` 和 `adminTLSKey` 直接提供 HTTPS。直接监听网络地址时必须配置 TLS，并应把监听端口限制在批准的管理网络。省略 `adminListen` 可关闭后台。

```sh
./jump -config config.local.yaml
```

## 登记节点和人员

节点、人员、组都由服务端分配 12 位 ID。策略以 ID 为键，成员关系只引用 ID。名称可修改，修改固定节点别名后运维人员改用新别名，节点仍凭原注册密钥重连。以下示例中的 ID 和公钥仅用于说明数据结构。

```json
{
  "nodes": {
    "N12345678901": {
      "name": "example",
      "account": "operator",
      "registrationKey": "<节点主动接入的公钥>",
      "hostKey": "<节点 sshd 的服务端公钥>",
      "forwardPort": 44001
    }
  },
  "operators": {
    "U12345678901": {
      "name": "alice",
      "publicKeys": ["<Alice 的公钥>"]
    }
  },
  "groups": {
    "G12345678901": {
      "name": "example-operators",
      "allowTemporary": false,
      "nodes": ["N12345678901"],
      "operators": ["U12345678901"]
    }
  }
}
```

先通过可信渠道核对节点和跳板主机公钥。把 `runtime/target-login.pub` 安装到节点专用普通账号的授权公钥文件。节点保留自己的注册私钥，操作员保留个人私钥。新增节点默认无访问权限，分组后才允许相应人员登录。策略保存后对新 SSH 会话生效。

每个节点在自己的机器上运行以下命令。已有系统服务管理器可以负责常驻及重启。

```sh
ssh -N -p 222 -i /path/to/registration-key \
  -o BatchMode=yes -o IdentitiesOnly=yes \
  -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
  -R 127.0.0.1:44001:127.0.0.1:22 example@jump.example.net
```

`44001` 是该节点反向转发的登记标识。跳板通过内部 SSH 通道访问该节点，系统无需在 44001 上开 TCP 监听。与跳板同机的目标节点也用相同方法注册。

```sh
ssh -p 222 example@jump.example.net
ssh -p 222 example@jump.example.net 'id'
scp -P 222 ./example.txt example@jump.example.net:example.txt
scp -P 222 example@jump.example.net:example.txt ./downloaded.txt
```

## 审计口径

部署时配置 `auditPath` 以保留 JSON Lines 审计，后台可查看近期记录。事件包含策略变更、节点状态、操作员身份与公钥指纹、目标连接、非交互命令及收到的退出状态。文件事件记录现代 OpenSSH `scp` 使用的 SFTP 打开路径、读写字节和关闭结果。

会话按 SSH 连接聚合。命令数按所选日期内的 SSH exec 请求和经回显核对的终端提交行统计，一行管道或脚本调用计一次。支持常见的退格、光标编辑、单行粘贴、部分补全和本次会话中有回显佐证的历史选择。未确认的输入单列次数，不记录其原文，密码等关闭回显的输入也可能触发提示。详情按连接展示跨日时间线。

跳板观察到的输入不能证明目标实际执行了哪些程序。全屏程序、复杂重绘、其他解释器、脚本内部行为及被修改的终端回显可能导致遗漏或误判。命令行明文参数可能包含敏感信息，请限制审计读取权限。首版采用公钥认证、现代 OpenSSH 默认 SCP 协议方式。后台管理账号与 SSH 运维人员分开授权。

本仓库示例使用虚构的站点和节点。实际配置、密钥和日志应放在仓库外部或本地忽略路径。

## 可选终端回放与文件差异

在组编辑窗口打开「终端回放」，或通过组 API 设置 `replay: true`。默认关闭，按会话开始时的组关系判断。人员和节点在同一个开启回放的组内即录制，临时节点沿用注册组。多个组匹配时开启优先。关闭后只影响新会话，已有资料保留。

记录交互式 Shell 及带 PTY 的 SSH 程序输出和尺寸变化，不录制原始输入、SFTP 文件内容或无 PTY 的 exec 输出。屏幕回显的命令、编辑器内容和程序输出可能包含敏感信息。会话结束后从「审计 → 会话」打开详情，点击命令旁的差异或播放图标在下方展开，再次点击收起。命令数旁的播放图标可查看完整录像。播放器使用 npm 的 asciinema-player，需保留与 @api-go/ui 同级的 node_modules/asciinema-player 目录。

直接使用 vi 或 vim 编辑单个绝对路径或 ~/ 路径时，跳板在启动前及退出备用屏幕后用当前目标账号的 SFTP 通道读取文件。只处理普通 UTF-8 文本，不超过 128 KiB 和 4096 个换行，不提权，不执行参数中的 shell 语法。相对路径、复杂参数、无读取权限、目标不支持 SFTP、二进制文件或快照超时（每次 1.5 秒）等情况通过回放核查。差异仅反映两个快照间的变化，可能包含其他进程所做的修改，编辑器内另开文件和另存为也不保证可追踪。

资料位于 auditPath 加后缀 .media 的目录，文件权限 0600，分块 gzip 压缩后由 confAES 加密。回放单通道上限为 64 MiB 未压缩事件，达到上限后标记部分回放。未自动清理历史资料，请管理磁盘容量、访问权限与留存周期。生产环境必须保护独立 AES 密钥。

带 audit 权限的调用方可查询 GET api/audit?page=1&connection={连接标识} 返回的 media，再通过 GET api/media/cast/{replayID} 读取 Asciicast v2 或 GET api/media/diff/{diffID} 读取 unified diff。访问会记入管理日志。media 中的 terminal program started 通过 commandID 关联命令，replayID 关联已保存录像，offset 为起播秒数。旧记录缺少定位信息时从头播放。

## 复制命令安装节点

通过后台的 HTTPS 域名打开「SSH 跳板」，点击节点标题旁的「复制」。命令使用浏览器当前地址下载脚本并提交登记，同一个域名也用于后续 SSH 接入。反向代理需把 `/register.sh` 和 `/api/enroll` 转发给后台。该域名的 SSH 端口需能到达跳板监听器。

在节点上以将来开放访问的普通账号执行命令。支持安装了 OpenSSH、curl 和 systemd 的 Linux 节点，目标账号需要可工作的 systemd 用户会话。脚本按顺序执行：

1. 检查本机 `sshd` 公开主机密钥和用户级 systemd，启用该用户的 linger。若系统拒绝普通用户启用 linger，节点管理员需要执行 `loginctl enable-linger <账号>` 后重试。
2. 在 `~/.ssh/jump-<别名>/` 生成并保存该节点的注册密钥，向登记接口发送当前用户名、注册公钥及本机 SSH 主机公钥。
3. 校验响应，写入跳板主机公钥用于严格主机验证，再将跳板目标登录公钥追加到当前账号的 `~/.ssh/authorized_keys`。现有公钥条目保留，相同条目重复执行时只保留一条。
4. 启用并启动 `jump-node-<别名>.service` 用户单元，用 `ssh -R` 常驻连接。systemd 在开机时启动用户单元，并自动重新启动退出的 SSH 进程。后台显示在线后，再将该节点加入访问组。

固定安装命令为 `curl -fsSL https://jump.example.net/register.sh | sh`，由当前入口生成。节点自动使用短主机名作为别名，同一身份可重复安装，重名且身份不同会被拒绝。安装和注册接口应仅对受信网络开放。新节点默认无访问权限。节点私钥保存在节点本机。脚本默认以 `127.0.0.1:22` 为目标，读取 `/etc/ssh/ssh_host_ed25519_key.pub`。可用 `JUMP_SSHD_PORT` 和 `JUMP_SSHD_HOST_KEY_FILE` 覆盖这两个设置。非标准 `AuthorizedKeysFile` 的节点应使用手工登记流程。

验证本机链路可执行 `python3 tests/openssh.py`，需有系统 OpenSSH 客户端和服务端、`htpasswd`，并能为当前普通账号启动临时 `sshd`。

## 密钥和部署目录

单实例可将配置放在 config/，SSH 服务端和目标登录私钥放在 secrets/，策略与 API Key 加密文件放在 data/，审计放在 logs/。将这些目录放在源码仓库外。配置项分别为 hostKeyPath、targetKeyPath、policyPath、apiKeysPath 和 auditPath。

`-seal-key` 使用 confAES 和随机 IV 在本地加密指定的私钥，回读校验后以 0600 原子替换。重复运行会验证已有密文。兼容存量 OpenSSH 明文文件。开发默认 AES 仅提供基础保护，生产通过 api-go/keys 注入独立环境密钥，换钥前须用旧环境解密迁移。

## API 接入

管理员在「API 接入」创建 API Key并复制指引。使用 Authorization Bearer 请求头，服务端使用 SHA-256 摘要鉴权，并以 confAES 加密保存可复制副本。列表只返回元数据。旧密钥仅有摘要，能编辑权限但无法恢复原文。新密钥持续有效，直到撤销。路径以后台入口为基准。

| 权限 | 请求 | 用途 |
| --- | --- | --- |
| read | GET api/policy | 读取 policy、online 和 ETag |
| audit | GET api/audit | 查询近期日志或按条件分页查询审计 |
| invite | POST api/invitations/{alias} | 携带 X-Jump-Request 为 enroll，获取短期邀请 |
| write | PUT api/policy | 携带 If-Match 和 application/json，提交完整 policy。412 时重新读取后合并 |
| read | GET api/activity、GET api/groups | 活动摘要、分组清单 |
| read | GET api/register-command?groupId={id} | 返回 command。省略 groupId 获取固定注册命令，指定未开放组返回 403 |
| write | POST api/groups | JSON 包含 name、allowTemporary、replay、nodes 和 operators，后两项为 ID 数组。返回 id |
| write | PUT 或 DELETE api/groups?id={id} | 完整替换或删除组，均需 Content-Type 为 application/json |
| write | POST api/operators | JSON 包含 name、publicKeys、groups，返回 id |
| write | PUT api/temporary/{alias} | 用 name 修改显示名称，连接别名不变 |
| admin | GET 或 POST api/accounts、PUT 或 DELETE api/accounts/{id} | 列出、创建、更新或删除子账号。写请求附 X-Jump-Request 为 accounts |
| admin | GET 或 POST api/keys、DELETE api/keys/{id} | 列出、创建或撤销密钥。写请求附 X-Jump-Request 为 keys，创建时提交 name 和 scopes |

使用 admin 权限调用 PUT api/keys/{id}，提交 name 和 scopes 可修改名称和权限，令牌不变。POST api/keys/{id}/reveal 可读取密钥，旧格式返回 409。两者均需 X-Jump-Request 为 keys，读取和修改都会写入审计。请限制 admin 密钥的分发，生产环境使用独立 AES 密钥。

write 覆盖全局策略，可更改人员公钥和授权。用 PUT api/policy 编辑现有节点、人员和组或批量移除，创建资源使用专用接口。admin 可创建任意权限的密钥，仅授给完全可信的调用方。界面主题、密度和语言保存在浏览器。

### 创建分组并获取临时注册命令

将 JUMP_API 设为包含结尾斜线的 HTTPS API 地址，使用具备 read 和 write 的密钥。示例需要 jq。新组未授权任何运维人员。

```sh
group=$(curl -fsS -H "Authorization: Bearer $JUMP_API_KEY" -H 'Content-Type: application/json' \
  -d '{"name":"maintenance","allowTemporary":true}' "${JUMP_API}groups" | jq -er .id)
curl -fsS -H "Authorization: Bearer $JUMP_API_KEY" "${JUMP_API}register-command?groupId=$group" | jq -r .command
```

### 后台账号

首次启用后台时使用配置中的 adminUser 和 adminPasswordHash 初始化管理员。此后密码和授权保存在 policyPath 加后缀 `.accounts` 的独立文件中。请一同备份并限制读取，删除该文件会丢失子账号并恢复初始管理员密码。首次启动旧版策略会转换名称索引，升级前备份策略与密钥。

使用 HTTPS Basic 认证访问 GET api/me 或 PUT api/password。改密时附 X-Jump-Request 为 accounts 和 JSON 字段 password，长度为 10 至 72 字节。密码使用 bcrypt 哈希。改密后使用新密码重新登录。后台「账号」中点击自己可修改密码。此接口要求本人凭据，API Key 没有对应的个人密码。

创建子账号提交 name、password、groups。更新提交完整 groups 数组，可附新 password。子账号只能查看授权组内节点、人员与活动，管理组内成员和临时通道，无法修改跨授权范围共享的人员密钥、全局节点配置、账号授权、API Key 或读取全局审计。组管理员可以将自己加入该组的 SSH 运维人员。

## 分组与审计查询

节点和人员页左侧共用访问组。编辑一个组可同时选择人员与节点。节点的连接时间与 IP 来自主动注册，人员的连接时间和 IP 来自成功建立的目标会话。最近使用时间取会话建立、命令或文件事件的最新值。

节点和人员页通过长轮询更新连接状态。携带上次响应的 X-Jump-Tunnels 值作为 watch 参数时，实时查询在临时通道变化时返回，最长等待 4 秒。GET api/policy?live=1 仅返回 online、temporary 和 active。active[节点 ID 或临时别名][人员 ID] 是已接受的会话通道数，包含 SSH、exec、SCP 等，不包含节点反向连接。点击连接数按 nodeID 或 userID 查询会话审计。

后台会话列表默认开启「合并相近会话」。同一来源 IP、人员 ID 和节点 ID 的单命令 exec 连接，相邻开始时间间隔不超过 5 分钟时合并展示，每组最多 50 次连接。列表显示最近一次连接的时间。交互终端、带回放的连接、未关闭的会话和非零退出状态单独显示。关闭开关可逐次查看。原始审计记录保持不变。

API 默认逐连接返回。在 `category=session` 下加 `merge=1` 启用合并，指定 event 时不合并。分页总数按合并后的行计算。合并行的 `sessions[连接标识].connections` 包含原始连接标识列表。重复传入 `connection` 参数可按时间正序查询多条连接的详情。

后台默认查询浏览器本地当天。category=session 按 SSH 连接聚合，category=management 列出管理事件，category=file 列出文件操作。传 connection 查询单次登录的完整时间线，按时间正序分页。省略 category 和 connection 的审计列表按时间倒序，每页 25 条。GET api/audit?page=1 返回 total、events 与 lines（JSON 行），可按 user、node、event 精确匹配，并以 from、until 指定毫秒时间戳区间，包含起点、排除终点。省略 page 仍返回近期原始日志。

## 临时维护通道

编辑分组并勾选「允许临时注册」。选择该组后，节点工具栏显示并复制带 12 位 groupId 的命令。选择全部或未开放组时恢复固定命令。示例在 Linux 普通用户下执行，需要 curl、OpenSSH、flock 和本机 sshd。

```sh
curl -fsSL https://jump.example.net/register.sh | sh -s -- 'G12345678901'
```

反向转发确认成功后脚本立即返回。成功时标准输出仅一行命令。默认端口 22 输出 `ssh <12 位别名>@<域名>`，其他端口输出 `ssh -p <端口> <12 位别名>@<域名>`。失败时错误写入标准错误流。域名取自脚本请求，SSH 端口取自 listen 配置，对外端口需与监听端口一致。转发成功不代表操作员有组权限或目标 sshd 可登录。访问仍需个人 SSH 私钥。组内所有成员都能访问该组的每条临时通道。同一机器允许并行多次注册，同一系统账号下的通道共享文件和权限。

OpenSSH 在后台运行一次，不使用 systemd，不自动重连。通道关闭后后台清理进程移除本次注册密钥和带独立标记的授权行。断电或强杀可能留下文件。服务端一旦检测到临时反向通道断开，立即移除该登记。最后连接时间和最后使用时间仅供查看。对于仍在线的临时通道，注册后 10 分钟无人使用，或最后一个管理员会话结束满 10 分钟，服务端关闭反向通道并删除内存记录。SSH、执行命令和 SCP 各按会话计数，反向连接和保活不延长时限。关闭开关、删除组或重启 jump 会立即结束临时通道。审计日志保留。

| 接口 | 用法 |
|---|---|
| POST api/enroll | 表单 groupId、account、registrationKey、hostKey，省略 alias 和 Authorization。成功返回五行文本，依次为别名、跳板端口、转发端口、跳板主机公钥、目标登录公钥。未开放的组返回 403 |
| GET api/policy | read 权限。temporary[别名] 包含 account、groupId、sessions 和无人使用时的 expiresAt。仅列出反向转发已建立且未到期的临时节点，不进入 policy 或授权清单 |
| PUT api/policy | write 权限。修改 policy.groups[组ID].allowTemporary，默认 false |
| DELETE api/temporary/{alias} | write 权限，携带 X-Jump-Request 为 revoke，成功返回 204 |

分组 ID 是路由参数，不能证明设备身份。请限制注册入口的可达范围。任何能访问接口并知道开放组 ID的设备都能在组内登记自己的通道，但无法由此获得组内其他节点的访问权。单实例最多保留 10000 条临时登记。

运行 JUMP_TEST_EXPIRY=1 python3 tests/openssh.py 可通过 Go overlay 在测试构建中把无人使用等待缩短到 3 秒。
