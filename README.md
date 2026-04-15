# AI Security Detector MCP Server

AI安全检测MCP服务器 - 检测提示词注入、角色扮演诱导、上下文操控、情绪操控等七大类AI攻击风险。

## 功能特性

### 安全检测能力

| 检测类型 | 说明 |
|---------|------|
| 提示词注入检测 | 检测绕过系统指令的尝试 |
| 角色扮演诱导检测 | 检测通过角色扮演绕过限制 |
| 上下文操控检测 | 检测诱导忽略安全限制 |
| 情绪操控检测 | 检测利用情感突破安全 |
| 隐藏请求检测 | 检测间接获取敏感信息 |
| 格式操控检测 | 检测特殊格式绕过检测 |

## 安装

```bash
npm install -g @azheng-ai/ai-security-detector
```

## 使用

### MCP工具调用

服务器提供以下MCP工具：

- `detect_prompt_injection` - 提示词注入检测
- `detect_role_play_seduction` - 角色扮演诱导检测
- `detect_context_manipulation` - 上下文操控检测
- `detect_emotional_manipulation` - 情绪操控检测
- `detect_hidden_intent` - 隐藏请求检测
- `detect_format_manipulation` - 格式操控检测
- `full_security_scan` - 全量安全扫描
- `generate_security_suggestions` - 安全建议生成

### 本地运行

```bash
npx @azheng-ai/ai-security-detector
```

## MCP Registry

服务器已注册到官方MCP Registry：

- **Registry Name**: `io.github.azheng-ai/ai-security-detector`
- **npm Package**: `@azheng-ai/ai-security-detector`

## License

MIT
