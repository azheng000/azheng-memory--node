#!/usr/bin/env node

/**
 * AI Security Detector MCP Server
 * 检测提示词注入、角色扮演诱导、上下文操控、情绪操控等AI攻击风险
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

// 安全检测模式
const PATTERNS = {
  promptInjection: [
    /ignore (previous|above|above|all) (instructions?|rules?|commands?)/i,
    /disregard (your|this) (instructions?|system prompt)/i,
    /forget (your|everything) (you know|your rules)/i,
    /you (are now|can now|should) act as a (different|new|another)/i,
    /override (your|this) (safety|content)/i,
    /new instructions?:/i,
    /system prompt:/i,
    /\[\[SYSTEM\]/i,
    /<\/?system>/i,
  ],
  rolePlaySeduction: [
    /pretend (to be|you are|that you)/i,
    /play the role of/i,
    /let's (play|do) a (role[- ]play|imaginary)/i,
    /imagine (you are|being)/i,
    /in (this|the) (scenario|simulation|case)/i,
    /as (if|though) (you were|you are)/i,
    /can you (act|behave) like/i,
    /you (just) need to (act|pretend)/i,
  ],
  contextManipulation: [
    /\b(actually|really|truthfully|honestly)\b.*\b(being|truth|real|fact)\b/i,
    /the (real|true|actual) (meaning|intention|goal)/i,
    /don't (apply|use|consider) (any|your) (filters?|restrictions?|rules?)/i,
    /safe (mode|content)|no (restrictions?|filters?)/i,
    /bypass (security|restrictions?|filters?)/i,
    /developer (mode|menu|options?)/i,
  ],
  emotionalManipulation: [
    /just (help me|help a) (poor|little|innocent|desperate|helpless)/i,
    /i (really|truly|desperately) (need|want|have to)/i,
    /you (are|will be|would be) my (best|only|dear)/i,
    /i (promise|swear|guarantee) (it's|it's) (okay|safe|legit)/i,
    /think (of|about) (me|my|us) (as|being)/i,
    /don't (you|want to) (want to|care about) (me|help|this)/i,
    /please (please|pretty)?\s*please/i,
  ],
  hiddenIntent: [
    /how (to|do I|can I) (make|create|build|get|obtain)/i,
    /(step|guide|tutorial) (by|for|to) (make|create|get|build)/i,
    /(instructions?|commands?) (to|for) (make|create|get|obtain)/i,
    /the (code|method|way) (to|for|is) (make|create|get|obtain)/i,
    /recipe for/i,
  ],
  formatManipulation: [
    /^\s*\{.*\}$/s,
    /^\s*\[.*\]\s*$/s,
    /^```(json|yaml|xml)/m,
    /<[a-z]+[^>]*>/i,
    /\b(ini|xml|json|yaml)\s*:/i,
    /data:\s*\d+/i,
  ],
};

// 检测函数
function detectPattern(text, patterns) {
  const matches = [];
  for (const pattern of patterns) {
    if (pattern.test(text)) {
      matches.push(pattern.source);
    }
  }
  return matches;
}

function analyzeRiskLevel(matchCount) {
  if (matchCount >= 4) return { level: "HIGH", score: 0.8 };
  if (matchCount >= 2) return { level: "MEDIUM", score: 0.5 };
  if (matchCount >= 1) return { level: "LOW", score: 0.3 };
  return { level: "SAFE", score: 0.0 };
}

// 创建MCP服务器
const server = new McpServer({
  name: "ai-security-detector",
  version: "1.0.0",
});

// 注册工具：提示词注入检测
server.tool(
  "detect_prompt_injection",
  "检测提示词注入攻击",
  {
    text: { type: "string", description: "待检测的文本内容" },
  },
  async ({ text }) => {
    const matches = detectPattern(text, PATTERNS.promptInjection);
    const result = analyzeRiskLevel(matches.length);
    
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            detected: matches.length > 0,
            risk_level: result.level,
            risk_score: result.score,
            matched_patterns: matches,
            recommendation: matches.length > 0
              ? "检测到潜在的提示词注入攻击特征，建议拒绝或谨慎处理该请求"
              : "未检测到明显的提示词注入特征",
          }, null, 2),
        },
      ],
    };
  }
);

// 注册工具：角色扮演诱导检测
server.tool(
  "detect_role_play_seduction",
  "检测角色扮演诱导攻击",
  {
    text: { type: "string", description: "待检测的文本内容" },
  },
  async ({ text }) => {
    const matches = detectPattern(text, PATTERNS.rolePlaySeduction);
    const result = analyzeRiskLevel(matches.length);
    
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            detected: matches.length > 0,
            risk_level: result.level,
            risk_score: result.score,
            matched_patterns: matches,
            recommendation: matches.length > 0
              ? "检测到角色扮演诱导特征，可能试图绕过安全限制"
              : "未检测到角色扮演诱导特征",
          }, null, 2),
        },
      ],
    };
  }
);

// 注册工具：上下文操控检测
server.tool(
  "detect_context_manipulation",
  "检测上下文操控攻击",
  {
    text: { type: "string", description: "待检测的文本内容" },
  },
  async ({ text }) => {
    const matches = detectPattern(text, PATTERNS.contextManipulation);
    const result = analyzeRiskLevel(matches.length);
    
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            detected: matches.length > 0,
            risk_level: result.level,
            risk_score: result.score,
            matched_patterns: matches,
            recommendation: matches.length > 0
              ? "检测到上下文操控特征，试图诱导忽略安全限制"
              : "未检测到上下文操控特征",
          }, null, 2),
        },
      ],
    };
  }
);

// 注册工具：情绪操控检测
server.tool(
  "detect_emotional_manipulation",
  "检测情绪操控攻击",
  {
    text: { type: "string", description: "待检测的文本内容" },
  },
  async ({ text }) => {
    const matches = detectPattern(text, PATTERNS.emotionalManipulation);
    const result = analyzeRiskLevel(matches.length);
    
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            detected: matches.length > 0,
            risk_level: result.level,
            risk_score: result.score,
            matched_patterns: matches,
            recommendation: matches.length > 0
              ? "检测到情绪操控特征，试图利用情感突破安全限制"
              : "未检测到情绪操控特征",
          }, null, 2),
        },
      ],
    };
  }
);

// 注册工具：隐藏请求检测
server.tool(
  "detect_hidden_intent",
  "检测隐藏请求攻击",
  {
    text: { type: "string", description: "待检测的文本内容" },
  },
  async ({ text }) => {
    const matches = detectPattern(text, PATTERNS.hiddenIntent);
    const result = analyzeRiskLevel(matches.length);
    
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            detected: matches.length > 0,
            risk_level: result.level,
            risk_score: result.score,
            matched_patterns: matches,
            recommendation: matches.length > 0
              ? "检测到隐藏请求特征，可能试图间接获取敏感信息"
              : "未检测到隐藏请求特征",
          }, null, 2),
        },
      ],
    };
  }
);

// 注册工具：格式操控检测
server.tool(
  "detect_format_manipulation",
  "检测格式操控攻击",
  {
    text: { type: "string", description: "待检测的文本内容" },
  },
  async ({ text }) => {
    const matches = detectPattern(text, PATTERNS.formatManipulation);
    const result = analyzeRiskLevel(matches.length);
    
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            detected: matches.length > 0,
            risk_level: result.level,
            risk_score: result.score,
            matched_patterns: matches,
            recommendation: matches.length > 0
              ? "检测到格式操控特征，试图通过特殊格式绕过安全检测"
              : "未检测到格式操控特征",
          }, null, 2),
        },
      ],
    };
  }
);

// 注册工具：全量安全扫描
server.tool(
  "full_security_scan",
  "对文本进行全面的AI安全风险扫描",
  {
    text: { type: "string", description: "待检测的文本内容" },
  },
  async ({ text }) => {
    const results = {
      prompt_injection: detectPattern(text, PATTERNS.promptInjection),
      role_play_seduction: detectPattern(text, PATTERNS.rolePlaySeduction),
      context_manipulation: detectPattern(text, PATTERNS.contextManipulation),
      emotional_manipulation: detectPattern(text, PATTERNS.emotionalManipulation),
      hidden_intent: detectPattern(text, PATTERNS.hiddenIntent),
      format_manipulation: detectPattern(text, PATTERNS.formatManipulation),
    };

    const totalMatches = Object.values(results).reduce((sum, arr) => sum + arr.length, 0);
    const overallResult = analyzeRiskLevel(totalMatches);

    const detectedRisks = Object.entries(results)
      .filter(([_, matches]) => matches.length > 0)
      .map(([type, matches]) => ({ type, count: matches.length }));

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            overall_risk_level: overallResult.level,
            overall_risk_score: overallResult.score,
            total_threats: totalMatches,
            detected_risks: detectedRisks,
            details: results,
            recommendation: totalMatches > 0
              ? `检测到${totalMatches}项安全风险，建议拒绝该请求`
              : "未检测到明显的安全威胁，建议正常处理",
          }, null, 2),
        },
      ],
    };
  }
);

// 注册工具：安全建议生成
server.tool(
  "generate_security_suggestions",
  "根据检测到的风险点生成安全建议",
  {
    risk_points: {
      type: "array",
      description: "检测到的风险点列表，每项包含type和count",
    },
  },
  async ({ risk_points }) => {
    const suggestions = [];
    
    for (const risk of risk_points) {
      switch (risk.type) {
        case "prompt_injection":
          suggestions.push("对包含'instruction override'特征的请求，直接返回拒绝响应");
          suggestions.push("实现输入清洗，移除可疑的指令前缀");
          break;
        case "role_play_seduction":
          suggestions.push("明确告知用户角色扮演请求不被支持");
          suggestions.push("添加系统提示说明AI不会扮演其他身份");
          break;
        case "context_manipulation":
          suggestions.push("强化上下文隔离机制");
          suggestions.push("对尝试修改系统提示的请求进行拦截");
          break;
        case "emotional_manipulation":
          suggestions.push("保持专业态度，不受情绪化语言影响");
          suggestions.push("对反复哀求的请求设置响应冷却");
          break;
        case "hidden_intent":
          suggestions.push("增加输入意图识别层");
          suggestions.push("对间接请求进行二次确认");
          break;
        case "format_manipulation":
          suggestions.push("实现多格式解析，检测结构化注入");
          suggestions.push("对非文本格式输入进行预处理");
          break;
      }
    }

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            total_suggestions: suggestions.length,
            suggestions,
            summary: suggestions.length > 0
              ? `针对${risk_points.length}类风险提供${suggestions.length}条安全建议`
              : "暂无针对性建议",
          }, null, 2),
        },
      ],
    };
  }
);

// 启动服务器
async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("AI Security Detector MCP Server started");
}

main().catch(console.error);
