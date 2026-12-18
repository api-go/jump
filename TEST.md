# 验证

在模块目录按 README 配置 libghostty-vt，使用 Go 1.26+ 和非 root 账号。OpenSSH 集成测试需要 ssh、sshd、ssh-keygen、scp、curl、htpasswd 和 Python 3。测试使用临时目录、回环地址和独立密钥。

```sh
GOWORK=off go vet ./...
GOWORK=off go test -v ./...
GOWORK=off go test -bench=. ./...
python3 tests/openssh.py
JUMP_TEST_EXPIRY=1 python3 tests/openssh.py
```

- 单元测试覆盖旧策略 ID 迁移、重复加载和跨组共享人员的授权边界。
- OpenSSH 测试覆盖密钥加密、注册、默认拒绝、改名、重启后重连、授权变更、命令、交互输入、SCP 上传下载和审计。安装脚本测试替代了 systemd、登录会话和 HTTPS 传输，SSH 使用真实本机进程。
- 临时通道覆盖同机并行、主动撤销、授权文件清理。设置 JUMP_TEST_EXPIRY 后仅测试构建使用 3 秒时限，验证首次无人使用、并发会话和最后一个会话退出后的清理。
- API 覆盖子账号、密码修改、撤权、禁止越权、动态创建组、获取命令和删除组。浏览器人工或自动验证选择不同组时显示命令与剪贴板一致。
- Darwin arm64、Apple M3 Max，BenchmarkDelegatedView 约 102 ns/op，样本含两组、一位共享人员，仅测内存过滤。
- 当前工作区无 ai/tools/getExports，使用 GOWORK=off go doc . 和源码路由交叉核对。服务为 main 包，无供外部导入的 Go API。

## 交互终端

- 单元测试覆盖仅回显局部重绘的历史命令、备用屏幕、隐藏输入、粘贴和终端补全。真实 SSH 测试使用 Bash 验证方向键和退格。
- GOWORK=off go test -bench=TerminalAudit -benchmem 轮流向 1、100、1000 个 80×24 虚拟终端提交短命令，计入回显解析和 JSON 审计编码，输出到 io.Discard。Linux amd64、i5-12400F、2 核容器中约 3.6 至 4.0 微秒每次。原生内存未计入 Go 分配指标。此结果不代表 SSH 连接容量。

- 多行粘贴、连续提交、粘贴取消和备用屏幕隔离有单元测试。集成测试覆盖关闭回放、带 PTY 的 exec 输出、加密落盘和未授权访问拒绝。
- 实机验证使用隔离组与临时文本文件，核对历史命令、Tab 补全、实际粘贴、vi 启动及编辑、差异优先展示和终端播放。

## v0.0.2 发布验证

- Linux amd64 双核容器运行 go vet、单元测试、竞态检测和基准测试。BenchmarkDelegatedView 为 107.4 ns/op，BenchmarkTerminalAudit 在 1、100、1000 个终端下分别为 3378、3509、3763 ns/op，均为 608 B/op、29 allocs/op。
- 浏览器验证 15 条命令各占独立行，切换差异、播放、收起时保持单个会话弹窗，收起后释放播放器。

## v0.0.3 临时注册和连接统计

- 注册脚本在反向转发确认后返回，标准输出仅一行 SSH 命令。转发请求被拒绝时，脚本以非零状态退出，标准输出为空，清理临时密钥和授权行。
- 使用 JUMP_TEST_EXPIRY=1 验证无人使用自动退出、同一人员两路并发、最后一条会话结束后重新计时、按节点和人员 ID 查询审计及多条临时通道独立清理。
- Linux amd64 双核容器中，BenchmarkDelegatedView 为 111.3 ns/op，BenchmarkTerminalAudit 在 1、100、1000 个终端下分别为 3539、3560、3894 ns/op，均为 608 B/op、29 allocs/op。

## v0.0.4 临时通道与会话合并

- 核对端口 22 和 222 的 SSH 命令输出。
- 断开一条临时反向通道，验证等待中的实时查询返回、完整与实时列表移除、原别名拒绝连接，同机另一条通道仍有效。

- 覆盖相邻五分钟边界、同 IP 不同端口、不同人员和节点隔离、交互终端与回放独立、合并后分页、搜索匹配和多连接正序查询。
- 浏览器使用模拟数据验证合并开关、连接次数和命令明细。OpenSSH 集成测试检查两次独立 exec 的合并结果与原始命令顺序。
- Linux amd64 双核容器中，BenchmarkDelegatedView 为 108.4 ns/op，BenchmarkTerminalAudit 在 1、100、1000 个终端下分别为 3481、3724、4076 ns/op，均为 608 B/op、29 allocs/op。
