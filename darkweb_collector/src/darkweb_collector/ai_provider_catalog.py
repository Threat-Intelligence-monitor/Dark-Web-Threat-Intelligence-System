"""Model services offered in the settings dialog and their data-plane contracts."""
from __future__ import annotations

from dataclasses import dataclass
import re
from urllib.parse import urlsplit


CHAT, RESPONSES, MESSAGES, GEMINI = "openai_chat", "openai_responses", "anthropic_messages", "gemini"
CN, GLOBAL, GATEWAY = "国内厂商", "国际厂商", "网关与本地"
PROTOCOLS = {
    CHAT: ("OpenAI 兼容 · Chat Completions", "https://api.openai.com/v1"),
    RESPONSES: ("OpenAI 兼容 · Responses", "https://api.openai.com/v1"),
    MESSAGES: ("Anthropic · Messages", "https://api.anthropic.com"),
    GEMINI: ("Google Gemini · generateContent", "https://generativelanguage.googleapis.com"),
}


@dataclass(frozen=True)
class WebTool:
    id: str
    label: str
    note: str
    model_pattern: str = ""
    protocols: tuple[str, ...] = (CHAT,)
    budget: str = "按调查问题补查，查询及原文阅读上限可在模型设置中调整"


@dataclass(frozen=True)
class Service:
    id: str
    label: str
    group: str
    base_url: str
    docs_url: str
    protocols: tuple[str, ...] = (CHAT,)
    endpoints: tuple[tuple[str, str], ...] = ()
    catalog: str = "remote"
    model_hint: str = ""
    requires_key: bool = True
    native: WebTool | None = None
    host_suffixes: tuple[str, ...] = ()
    manual_catalog_hosts: tuple[str, ...] = ()
    native_regions: tuple[tuple[str, str], ...] = ()
    native_catalog_capability: str = ""

    def public(self) -> dict:
        web = self.native
        return {
            "id": self.id, "label": self.label, "group": self.group, "base_url": self.base_url, "docs_url": self.docs_url,
            "protocol": self.protocols[0], "protocols": self.protocols,
            "endpoints": [{"label": label, "url": url} for label, url in self.endpoints],
            "requires_key": self.requires_key, "catalog": self.catalog, "model_hint": self.model_hint,
            "host_suffixes": self.host_suffixes, "native_provider": web.id if web else None,
            "manual_catalog_hosts": self.manual_catalog_hosts, "native_regions": dict(self.native_regions),
            "native_catalog_capability": self.native_catalog_capability,
            "native_model_pattern": web.model_pattern if web else "", "native_protocols": web.protocols if web else (),
            "native_label": web.label if web else "", "native_note": web.note if web else "",
            "native_budget": web.budget if web else "",
        }

    def supports_web(self, protocol: str, model: str, base_url: str = "") -> bool:
        if not self.native or not model or protocol not in self.native.protocols:
            return False
        host = (urlsplit(base_url).hostname or "").rstrip(".")
        pattern = next((p for suffix, p in self.native_regions if host == suffix or
                        (suffix.startswith(".") and host.endswith(suffix))), self.native.model_pattern)
        return not pattern or bool(re.fullmatch(pattern, model))

    def can_discover(self, url: str) -> bool:
        return self.catalog == "remote" and (urlsplit(url).hostname or "").rstrip(".") not in self.manual_catalog_hosts

    def can_configure_web(self, protocol: str, model: str, url: str) -> bool:
        return self.supports_web(protocol, model, url) or bool(
            self.native_catalog_capability and self.native and model and protocol in self.native.protocols)


OPENAI_WEB = WebTool("openai", "模型自带搜索（OpenAI）", "使用 Responses 的 web_search，服务商按工具和模型用量计费。",
                     protocols=(CHAT, RESPONSES))
DEEPSEEK_WEB = WebTool("deepseek", "模型自带搜索（DeepSeek）", "使用 DeepSeek 服务端工具，模型 token 按所选模型计费。",
                       r"deepseek-(?:flash|v4-flash(?:-vision-exp)?|v4-pro)", (CHAT, RESPONSES),
                       "按调查问题补查，模型内部的网页动作由 DeepSeek 决定")
QWEN_WEB = WebTool("qwen", "百炼联网搜索", "请求使用同地域百炼 Key，需所选模型与地域支持联网搜索。",
                   r"qwen-(?:plus(?:-latest)?|flash|max)|qwen4-max|qwen3\.8-(?:max(?:-0902)?|flash|27b|2\.4t-a95b)|qwen3\.7-(?:max(?:-preview)?|plus|flash)|qwen3\.[56]-(?:plus|flash|27b|35b-a3b)|qwen3\.5-(?:122b-a10b|397b-a17b)")
_QWEN_38 = r"qwen3\.8-(?:max(?:-0902)?|flash)"
_QWEN_SG = r"qwen3\.8-(?:max(?:-0902)?|flash|27b|2\.4t-a95b)|qwen3\.7-(?:max|plus|flash)|qwen3\.[56]-(?:plus|flash|27b|35b-a3b)|qwen3\.5-(?:122b-a10b|397b-a17b)"

SERVICES = (
    Service("openai", "OpenAI", GLOBAL, "https://api.openai.com/v1", "https://developers.openai.com/api/reference/resources/models/methods/list/",
            (CHAT, RESPONSES), native=OPENAI_WEB),
    Service("deepseek", "DeepSeek", CN, "https://api.deepseek.com", "https://api-docs.deepseek.com/zh-cn/",
            (CHAT, RESPONSES), native=DEEPSEEK_WEB),
    Service("qwen", "阿里云百炼 · 通义千问", CN, "https://dashscope.aliyuncs.com/compatible-mode/v1",
            "https://help.aliyun.com/zh/model-studio/compatibility-of-openai-with-dashscope",
            endpoints=(("北京公共地址", "https://dashscope.aliyuncs.com/compatible-mode/v1"),
                       ("新加坡公共地址", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"),
                       ("美国", "https://dashscope-us.aliyuncs.com/compatible-mode/v1")),
            host_suffixes=(".cn-beijing.maas.aliyuncs.com", ".ap-southeast-1.maas.aliyuncs.com", ".cn-hongkong.maas.aliyuncs.com",
                           ".ap-northeast-1.maas.aliyuncs.com", ".eu-central-1.maas.aliyuncs.com"), native=QWEN_WEB,
            manual_catalog_hosts=("dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com"),
            model_hint="公共地址可手填模型，北京、新加坡等地域可用控制台的工作空间专属地址读取目录",
            native_regions=(("dashscope-us.aliyuncs.com", _QWEN_38 + "|qwen4-max"), ("dashscope-intl.aliyuncs.com", _QWEN_SG),
                            (".ap-southeast-1.maas.aliyuncs.com", _QWEN_SG), (".cn-hongkong.maas.aliyuncs.com", _QWEN_38),
                            (".ap-northeast-1.maas.aliyuncs.com", _QWEN_38), (".eu-central-1.maas.aliyuncs.com", _QWEN_38))),
    Service("glm", "智谱 GLM · Z.AI", CN, "https://open.bigmodel.cn/api/paas/v4", "https://docs.bigmodel.cn/cn/api/introduction",
            endpoints=(("中国", "https://open.bigmodel.cn/api/paas/v4"), ("国际", "https://api.z.ai/api/paas/v4")),
            catalog="manual", model_hint="填写所选地区开放平台中的对话模型 ID",
            native=WebTool("glm", "智谱官方网页搜索", "使用同一密钥调用独立搜索接口，按所选区域的搜索服务计费。")),
    Service("kimi", "月之暗面 · Kimi", CN, "https://api.moonshot.cn/v1", "https://platform.kimi.com/docs/guide/best-practices-for-web-search",
            endpoints=(("中国", "https://api.moonshot.cn/v1"), ("国际", "https://api.moonshot.ai/v1")),
            native=WebTool("kimi", "Kimi 官方搜索 API", "使用同一密钥调用官方搜索接口，搜索用量另计。")),
    Service("ark", "火山方舟 · 豆包", CN, "https://ark.cn-beijing.volces.com/api/v3",
            "https://console.volcengine.com/ark/region%3Acn-beijing/docs/models-api", model_hint="选择模型 ID，或输入控制台的推理接入点 ID",
            native=WebTool("ark", "方舟联网搜索", "适用于目录中支持联网且已开通服务的方舟模型。", r"doubao-seed-2-1-pro-260915"),
            native_catalog_capability="features.tools.web_search"),
    Service("qianfan", "百度千帆 · 文心", CN, "https://qianfan.baidubce.com/v2", "https://cloud.baidu.com/doc/qianfan-api/s/5mwbqlqos",
            native=WebTool("qianfan", "千帆官方网页搜索", "使用同一密钥调用千帆 AI 搜索，需开通搜索服务，搜索用量另计。")),
    Service("hunyuan", "腾讯 TokenHub · 混元", CN, "https://tokenhub.tencentmaas.com/v1", "https://cloud.tencent.com/document/product/1823/130078",
            native=WebTool("hunyuan", "混元联网搜索", "需在广州地域为对应混元模型开通联网能力。", r"hy[34]")),
    Service("hunyuan_legacy", "腾讯混元 · 原 API", CN, "https://api.hunyuan.cloud.tencent.com/v1",
            "https://cloud.tencent.com/document/product/1729/111007", catalog="manual", model_hint="填写原混元控制台已开通的模型 ID"),
    Service("minimax", "MiniMax", CN, "https://api.minimax.cn/v1", "https://platform.minimax.cn/docs/guides/text-generation",
            endpoints=(("中国", "https://api.minimax.cn/v1"), ("国际", "https://api.minimax.io/v1")),
            native=WebTool("minimax", "MiniMax 网页搜索", "使用 MiniMax Responses 的服务端搜索工具，需账号支持该 Beta 功能。",
                           r"MiniMax-M3\.1-Flash")),
    Service("stepfun", "阶跃星辰 · StepFun", CN, "https://api.stepfun.com/v1", "https://platform.stepfun.com/",
            endpoints=(("中国", "https://api.stepfun.com/v1"), ("国际", "https://api.stepfun.ai/v1")),
            catalog="manual", model_hint="填写阶跃星辰控制台的文本模型 ID"),
    Service("mimo", "小米 MiMo", CN, "https://api.xiaomimimo.com/v1", "https://platform.xiaomimimo.com/",
            model_hint="选择提供文本回复的 MiMo 模型",
            native=WebTool("mimo", "MiMo 联网搜索", "需在 MiMo 控制台启用插件，使用时计入搜索和模型用量。",
                           r"mimo-v2\.6-(?:flash|pro(?:-ultraspeed)?)")),
    Service("anthropic", "Anthropic · Claude", GLOBAL, "https://api.anthropic.com/v1", "https://platform.claude.com/docs/en/api/models/list",
            (MESSAGES,), native=WebTool("anthropic", "Claude 网页搜索", "使用 Anthropic 服务端搜索工具，需组织启用并按厂商规则计费。",
                                        r"claude-(?:opus|sonnet|haiku)-4(?:[-.].+)?|claude-3-7-sonnet-.+|claude-opus-5-5(?:-.+)?", (MESSAGES,)),
            native_catalog_capability="capabilities.server_tools.web_search.supported"),
    Service("gemini", "Google · Gemini", GLOBAL, "https://generativelanguage.googleapis.com/v1beta",
            "https://ai.google.dev/api/models", (GEMINI,)),
    Service("xai", "xAI · Grok", GLOBAL, "https://api.x.ai/v1", "https://docs.x.ai/developers/tools/citations",
            (CHAT, RESPONSES), native=WebTool("xai", "Grok 网页搜索", "使用 xAI 服务端搜索，按工具及模型用量计费。",
                                              r"grok-[4-9].*", (CHAT, RESPONSES))),
    Service("mistral", "Mistral AI", GLOBAL, "https://api.mistral.ai/v1", "https://docs.mistral.ai/api/",
            native=WebTool("mistral", "Mistral 网页搜索", "使用 Mistral Conversations 的网页搜索工具，需账号具备相应权限。",
                           r"mistral-(?:large|medium|small)(?:-.+)?")),
    Service("cohere", "Cohere · Command", GLOBAL, "https://api.cohere.ai/compatibility/v1", "https://docs.cohere.com/v2/docs/compatibility-api",
            endpoints=(("官方", "https://api.cohere.ai/compatibility/v1"), ("官方 .com", "https://api.cohere.com/compatibility/v1"))),
    Service("perplexity", "Perplexity Agent API", GLOBAL, "https://api.perplexity.ai/v1", "https://docs.perplexity.ai/docs/agent-api/openai-compatibility",
            (RESPONSES,), native=WebTool("perplexity", "Perplexity 网页搜索", "使用 Agent API 的搜索工具，按服务商用量计费。", protocols=(RESPONSES,))),
    Service("openrouter", "OpenRouter", GATEWAY, "https://openrouter.ai/api/v1", "https://openrouter.ai/docs/api/api-reference/models/get-models",
            (CHAT, RESPONSES), native=WebTool("openrouter", "OpenRouter 服务端搜索", "Web 搜索使用 OpenRouter 的 Exa 引擎，由 OpenRouter 计费。",
                                              protocols=(CHAT, RESPONSES))),
    Service("siliconflow", "硅基流动 · SiliconFlow", GATEWAY, "https://api.siliconflow.cn/v1", "https://docs.siliconflow.com/en/api-reference/models/get-model-list",
            endpoints=(("中国", "https://api.siliconflow.cn/v1"), ("国际", "https://api.siliconflow.com/v1"))),
    Service("groq", "GroqCloud", GATEWAY, "https://api.groq.com/openai/v1", "https://console.groq.com/docs/models"),
    Service("together", "Together AI", GATEWAY, "https://api.together.ai/v1", "https://docs.together.ai/docs/inference/openai-compatibility",
            endpoints=(("默认", "https://api.together.ai/v1"), ("美国地域", "https://us-api.together.ai/v1"))),
    Service("fireworks", "Fireworks AI", GATEWAY, "https://api.fireworks.ai/inference/v1", "https://docs.fireworks.ai/tools-sdks/openai-compatibility",
            model_hint="目录显示 Fireworks 公共无服务器模型，也可填写自己的部署模型标识"),
    Service("huggingface", "Hugging Face Inference Providers", GATEWAY, "https://router.huggingface.co/v1",
            "https://huggingface.co/docs/inference-providers/hub-api"),
    Service("nvidia", "NVIDIA API Catalog", GATEWAY, "https://integrate.api.nvidia.com/v1",
            "https://docs.api.nvidia.com/nim/reference/llm-apis"),
    Service("azure", "Azure OpenAI · API Key", GATEWAY, "", "https://learn.microsoft.com/en-us/azure/developer/ai/how-to/switching-endpoints",
            (CHAT, RESPONSES), catalog="manual", model_hint="填写此 Azure 资源上的部署名称", host_suffixes=(".openai.azure.com", ".services.ai.azure.com")),
    Service("local", "本地模型", GATEWAY, "http://127.0.0.1:11434/v1", "https://docs.ollama.com/api/openai-compatibility",
            endpoints=(("Ollama", "http://127.0.0.1:11434/v1"), ("vLLM", "http://127.0.0.1:8000/v1"),
                       ("LM Studio", "http://127.0.0.1:1234/v1"), ("llama.cpp", "http://127.0.0.1:8080/v1")),
            requires_key=False, model_hint="选择本机或内网服务已加载的对话模型"),
    Service("custom", "自定义兼容服务", "自定义", "", "", (CHAT, RESPONSES, MESSAGES, GEMINI), requires_key=False,
            model_hint="填写网关提供的模型标识", native=OPENAI_WEB),
)
BY_ID = {service.id: service for service in SERVICES}
NATIVE_WEB_PROVIDERS = {p.native.id: p.label for p in SERVICES if p.native and p.id != "custom"}
NATIVE_WEB_PROVIDERS.update(openai="OpenAI", deepseek="DeepSeek")


def origin(url: str) -> tuple:
    parsed = urlsplit(url)
    return parsed.scheme, (parsed.hostname or "").lower().rstrip("."), parsed.port or (443 if parsed.scheme == "https" else 80)


def _urls(service):
    return [service.base_url, *(url for _, url in service.endpoints)]


_OFFICIAL_HOSTS = {origin(url)[1]: p for p in SERVICES if p.requires_key for url in _urls(p) if url}


def official_host(host: str) -> Service | None:
    host = host.lower().rstrip(".")
    if host in _OFFICIAL_HOSTS:
        return _OFFICIAL_HOSTS[host]
    return next((p for p in SERVICES if any(host.endswith(suffix) and re.fullmatch(r"[a-z0-9][a-z0-9-]*", host[:-len(suffix)])
                                            for suffix in p.host_suffixes)), None)


def resolve_service(url: str, selected: str = "") -> Service:
    scheme, host, port = origin(url)
    service = official_host(host) if scheme == "https" and port == 443 else None
    if service:
        return service
    return BY_ID["local" if selected == "local" else "custom"]


def catalog() -> dict:
    return {"providers": [s.public() for s in SERVICES],
            "protocols": [{"id": key, "label": label, "url": url} for key, (label, url) in PROTOCOLS.items()]}


def plain_model_issue(service: str, model: str) -> str:
    """These dedicated models can search with the private answer payload even when tools are omitted."""
    model = model.lower()
    name, *variants = model.split(":")
    if service == "openrouter" and "@preset/" in model:
        return "OpenRouter 预设可在服务器附加工具，请直接选择通用文本模型"
    if ((service in ("openai", "openrouter", "azure") and
         re.fullmatch(r"(?:openai/)?gpt-(?:5-search-api|4o(?:-mini)?-search-preview)(?:-\d{4}-\d{2}-\d{2})?", name))
            or (service == "openrouter" and ("online" in variants or model.startswith("perplexity/sonar")))
            or (service == "groq" and model in ("groq/compound", "groq/compound-mini"))):
        return "该模型会自动使用外部搜索，请选择可关闭联网的通用文本模型"
    return ""
