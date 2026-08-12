# 项目描述：Context-Aware AppSec Auto-Fix Agent

## 业务背景

研发团队通常已经接入 SAST 与 SCA，但扫描结果仍需要安全工程师逐条理解代码结构、确认运行时暴露面、查阅修复规范、修改代码并验证测试。纯 RAG 只能解释漏洞，无法可靠地选择修复策略、调用仓库工具、保留历史决策或证明补丁安全，因此大量中低风险 finding 长期积压，高风险 finding 又容易被不透明的自动修改放大风险。

本项目把安全扫描结果转化为一条可审计的 remediation workflow：只对已批准、可确定性变换的规则自动生成补丁，在隔离工作区执行策略门和测试；涉及 SQL、认证、授权、密钥、生产基础设施等高风险修改时停止自动化并返回人工审核证据。

## 技术栈

- Python、LangGraph：以条件状态图编排 context preparation、skill decision、isolated patch、policy gate 和 verification。
- RAGFlow：检索内部 AppSec policy、修复标准和历史 runbook；未配置或故障时显式降级到本地 policy RAG。
- Skills：将 subprocess hardening、safe YAML、dependency upgrade 和 manual review 封装成可复用、可测试的能力。
- MCP：使用官方 Python SDK，通过 stdio 完成工具发现、受控源码读取、编译和测试验证。
- Memory：按 rule ID 保存历史修复结果，与静态 policy RAG 分离，支持后续决策复用。
- Context Engineering：在固定预算内组合 finding、仓库架构、源码片段、策略证据和历史修复。
- Docker、Git unified diff：提供可复现运行环境和 IDE/PR 可审查补丁。
- Evaluation & Monitoring：版本化 eval cases、JSONL traces、verified-fix rate、human-review rate、p95 latency。

## 功能链路

1. 读取标准化 SAST/SCA finding，扫描语言、manifest 和测试结构。
2. 通过 MCP 读取目标源码；从 RAGFlow 检索匹配的安全策略，并召回同类修复 Memory。
3. Context Builder 压缩证据，Skill Router 选择确定性修复或人工审核路线。
4. 在临时隔离副本中生成 unified diff，限制路径和 patch 大小。
5. 通过 MCP 执行 compile 与 test；只有 policy 和 verification 同时通过才标记为 verified。
6. 输出 patch、证据、决策原因、工具后端、trace ID、耗时和完整 agent steps。

## 简历描述

**Context-Aware AppSec Auto-Fix Agent | Python, LangGraph, RAGFlow, MCP, Docker**

- Built a context-aware AppSec remediation agent that correlates SAST/SCA findings with repository architecture, source context, internal security policy, and prior fix outcomes to decide whether a vulnerability is safe to auto-remediate.
- Orchestrated reusable remediation Skills with LangGraph and permission-scoped MCP tools; combined RAGFlow policy retrieval, bounded cross-run Memory, and explicit Context budgeting across long-running fix workflows.
- Generated reviewable Git patches in isolated workspaces and enforced path/diff policy, compilation, and test gates; added versioned evals and trace metrics for skill accuracy, verified-fix rate, human-review rate, and p95 latency.
