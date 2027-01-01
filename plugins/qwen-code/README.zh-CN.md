# Qwen Code 的 Little Canary 扩展

[English](README.md)

此 Hermes Labs 可选扩展会在主模型收到本轮消息前，检查 Qwen Code 在
`submitted_prompt` 字段中捕获的文本。该字段会发送到 `127.0.0.1` 上的
Little Canary。已在 macOS 上验证 Qwen Code **0.30.3**。

## 安装并启用

准备 Python 3.9 或更高版本（确保 PATH 中有 `python3`）、Qwen Code，以及
已安装 `qwen2.5:1.5b` 模型的本地 Ollama。在一个终端中运行 Little Canary 0.5.2。

```sh
NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
  uvx --from little-canary==0.5.2 little-canary serve --mode block \
  --canary-model qwen2.5:1.5b --ollama-url http://127.0.0.1:11434 --timeout 10
```

在同意 Qwen 的安装提示前，请查看扩展随附的钩子配置和脚本。
[扩展清单](qwen-extension.json) · [筛查脚本](screen_submission.py)

从包含此扩展的 Little Canary 仓库根目录安装。

```sh
qwen extensions install ./plugins/qwen-code
qwen extensions list
```

将 `qwen_hook_dir` 设置为列表中显示的扩展安装路径。为此安装启用筛查，然后照常运行 Qwen。

```sh
qwen_hook_dir='/absolute/path/to/little-canary-prompt-screening'
python3 -I "$qwen_hook_dir/screen_submission.py" enable --record-status
qwen
```

同一配置也适用于 `qwen -p 'Describe a green tile.'`。钩子从扩展安装目录读取私有的
`screening-config.json`。配置缺失或无效时，本轮继续且不执行检查。服务端口与默认的
18421 不同时，在 `enable` 后添加 `--port PORT` 并指定服务端口。

可选参数 `--record-status` 会将时间、检查状态、处理结果和固定说明追加到安装目录中的
`screening-status.jsonl`。Qwen Code 0.30.3 的终端输出可能省略钩子提示，请查看状态文件
获取检查结果。

## 查看结果

| 检查状态 | 处理结果 |
| --- | --- |
| `exercised` | 服务已对 Qwen 在 `submitted_prompt` 中提供的文本完成行为检查。返回 `safe: true` 时继续本轮，返回 `safe: false` 时拦截。 |
| `structural-only` | 结构规则在行为检查前拦截本轮。 |
| `unavailable` | 检查不完整或服务不可用时继续本轮，除非服务明确返回有效的拦截结果。长文本因检查未完成或未开始而被拦截时，原因中会说明；这不代表发现了问题。 |
| `uninspected` | 未启用筛查或缺少捕获文本时，本轮继续且不调用 Little Canary。 |

检查仅覆盖 Qwen 提供的字段。在测试的终端界面中，从历史记录重新提交未改动的文本时，
Qwen 再次提供该字段，扩展也再次检查。缺少该字段时不执行检查。若 Qwen 只为较大的
粘贴内容提供简短占位符，剪贴板中的原始文本仍未受检查。文件、附件、历史轮次和工具
结果均在此范围之外。工具调用后的继续请求会跳过该事件。请保留工具和数据访问的
运行时控制。

## 停用或卸载

运行已安装的脚本可停止此安装的筛查。

```sh
python3 -I "$qwen_hook_dir/screen_submission.py" disable
```

运行 `qwen extensions uninstall little-canary-prompt-screening`，然后重启 Qwen，
即可移除扩展、配置及其状态文件。用完后可在对应终端停止 Little Canary 服务。

由 Hermes Labs 维护，采用 [Apache 2.0](LICENSE) 许可。
