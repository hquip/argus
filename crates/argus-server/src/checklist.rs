//! The manual audit checklist auditors work through, kept per project.

use crate::auth::{Actor, AuditDetail};
use crate::store::{self, Checklist, Mark, Review, ScanState};
use crate::tenant::Tenant;
use crate::{bad, find, ApiResult, Shared};
use argus_engine::{Finding, Severity};
use axum::extract::{Extension, Path as UrlPath};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const MAX_NOTE: usize = 4096;
const MAX_RELATED: usize = 50;

/// `(id, title, what to look at, CWEs of related findings)`.
type Template = (&'static str, &'static str, &'static str, &'static [u32]);

const CATEGORIES: [(&str, &[Template]); 6] = [
    (
        "鉴权与越权",
        &[
            (
                "auth-entry",
                "敏感接口均要求登录认证",
                "对照“路由入口”逐一确认未鉴权接口是否应公开。",
                &[306, 862],
            ),
            (
                "auth-idor",
                "按资源归属做水平越权校验",
                "查询、修改、删除时是否校验数据属于当前用户或租户。",
                &[639, 863],
            ),
            (
                "auth-role",
                "管理功能做垂直越权校验",
                "管理接口在服务端校验角色，而非仅靠前端隐藏。",
                &[285, 269],
            ),
            (
                "auth-token",
                "会话与令牌安全",
                "JWT 验签与过期、登出失效、Cookie 属性、弱口令与爆破防护。",
                &[287, 347, 384, 614, 307],
            ),
            (
                "auth-csrf",
                "跨站请求与跨域策略",
                "CSRF 防护、CORS 来源白名单与凭据携带。",
                &[352, 942],
            ),
        ],
    ),
    (
        "注入类",
        &[
            (
                "inj-sql",
                "SQL / ORM 注入",
                "拼接 SQL、MyBatis ${}、排序与表名字段。",
                &[89, 564],
            ),
            (
                "inj-cmd",
                "命令与代码注入",
                "系统命令、eval、表达式语言、脚本引擎。",
                &[77, 78, 94, 95, 917],
            ),
            (
                "inj-template",
                "模板注入与 XSS",
                "服务端模板、未转义输出、富文本。",
                &[79, 1336],
            ),
            (
                "inj-ssrf",
                "SSRF 与开放重定向",
                "服务端请求目标、回调地址、跳转参数。",
                &[918, 601],
            ),
            (
                "inj-other",
                "LDAP / XPath / JNDI / XML 注入",
                "目录查询、XPath 表达式、JNDI 名称、XML 外部实体。",
                &[90, 611, 643, 74],
            ),
        ],
    ),
    (
        "反序列化与框架组件",
        &[
            (
                "des-object",
                "不安全的反序列化",
                "原生序列化、Fastjson、Jackson、YAML、pickle、unserialize。",
                &[502],
            ),
            (
                "des-framework",
                "框架危险配置",
                "Actuator、调试模式、管理控制台、Shiro 默认密钥。",
                &[16, 200, 489],
            ),
            (
                "des-deps",
                "第三方组件已知漏洞",
                "核对依赖清单与可达性结果，确认升级计划。",
                &[937, 1035, 1104, 1395],
            ),
            (
                "des-pollution",
                "动态属性与批量赋值",
                "原型污染、反射调用、对象自动绑定。",
                &[470, 915, 1321],
            ),
        ],
    ),
    (
        "文件操作与路径穿越",
        &[
            (
                "file-path",
                "路径穿越",
                "下载、读取、删除接口中的文件名与目录拼接。",
                &[22, 23, 73],
            ),
            (
                "file-upload",
                "任意文件上传",
                "扩展名与内容校验、存储位置、能否被解析执行。",
                &[434],
            ),
            (
                "file-include",
                "文件包含与压缩包解压",
                "动态 include、Zip Slip、解压炸弹。",
                &[98, 409],
            ),
            (
                "file-temp",
                "临时文件与权限",
                "可预测的临时文件名、过宽的文件权限。",
                &[377, 732],
            ),
        ],
    ),
    (
        "业务逻辑与并发",
        &[
            (
                "biz-amount",
                "金额与数量校验",
                "负数、超大值、精度、前端传入价格。",
                &[20, 190],
            ),
            (
                "biz-flow",
                "流程绕过与重放",
                "步骤跳过、状态机校验、验证码与支付回调重放。",
                &[294, 840, 841],
            ),
            (
                "biz-race",
                "并发与幂等",
                "库存、余额、优惠券的竞态条件与事务隔离。",
                &[362, 367],
            ),
            (
                "biz-limit",
                "频率限制与资源耗尽",
                "短信、导出、查询接口的限流与分页上限。",
                &[400, 770, 799],
            ),
        ],
    ),
    (
        "配置与密钥管理",
        &[
            (
                "cfg-secret",
                "源码与配置中无硬编码密钥",
                "数据库口令、云 AK/SK、私钥、令牌。",
                &[259, 321, 798],
            ),
            (
                "cfg-crypto",
                "密码算法与传输安全",
                "弱算法、固定 IV、证书校验、TLS 版本、口令哈希。",
                &[295, 326, 327, 328, 329, 330, 338, 916],
            ),
            (
                "cfg-log",
                "日志与错误信息不泄露敏感数据",
                "口令、证件号、堆栈信息。",
                &[117, 209, 532],
            ),
            (
                "cfg-deploy",
                "部署与基础设施配置",
                "容器权限、对外端口、存储桶、默认账号。",
                &[250, 284, 1188],
            ),
        ],
    ),
];

#[derive(Serialize)]
pub(crate) struct Related {
    pub(crate) fingerprint: String,
    pub(crate) title: String,
    pub(crate) severity: Severity,
    pub(crate) file: String,
    pub(crate) line: usize,
}

#[derive(Serialize)]
pub(crate) struct Item {
    pub(crate) id: &'static str,
    pub(crate) category: &'static str,
    pub(crate) title: &'static str,
    pub(crate) hint: &'static str,
    pub(crate) status: Review,
    pub(crate) note: String,
    pub(crate) updated_by: String,
    pub(crate) updated_at: u64,
    pub(crate) findings: Vec<Related>,
    /// All related findings, including those not listed.
    pub(crate) finding_count: usize,
}

#[derive(Serialize)]
pub(crate) struct View {
    pub(crate) items: Vec<Item>,
    pub(crate) total: usize,
    pub(crate) reviewed: usize,
    pub(crate) risks: usize,
    pub(crate) percent: usize,
}

pub(crate) fn known(id: &str) -> bool {
    CATEGORIES.iter().any(|c| c.1.iter().any(|t| t.0 == id))
}

fn cwe(finding: &Finding) -> Option<u32> {
    finding.cwe.strip_prefix("CWE-")?.parse().ok()
}

/// Share of the items an auditor has reviewed.
pub(crate) fn percent(marks: &Checklist) -> usize {
    view(marks, &[]).percent
}

pub(crate) fn view(marks: &Checklist, findings: &[Finding]) -> View {
    let items: Vec<Item> = CATEGORIES
        .iter()
        .flat_map(|(category, items)| items.iter().map(move |t| (*category, t)))
        .map(|(category, &(id, title, hint, cwes))| {
            let mut related: Vec<&Finding> = findings
                .iter()
                .filter(|f| cwe(f).is_some_and(|c| cwes.contains(&c)))
                .collect();
            related.sort_by_key(|f| std::cmp::Reverse(f.severity));
            let finding_count = related.len();
            let mark = marks.get(id).cloned().unwrap_or_default();
            Item {
                id,
                category,
                title,
                hint,
                status: mark.status,
                note: mark.note,
                updated_by: mark.by,
                updated_at: mark.at,
                findings: related
                    .into_iter()
                    .take(MAX_RELATED)
                    .map(|f| Related {
                        fingerprint: f.fingerprint.clone(),
                        title: f.title.clone(),
                        severity: f.severity,
                        file: f.file.clone(),
                        line: f.line,
                    })
                    .collect(),
                finding_count,
            }
        })
        .collect();
    let total = items.len();
    let reviewed = items.iter().filter(|i| i.status != Review::Pending).count();
    View {
        total,
        reviewed,
        risks: items.iter().filter(|i| i.status == Review::Risk).count(),
        percent: reviewed * 100 / total,
        items,
    }
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new().route("/api/scans/{id}/checklist", get(show).put(update))
}

fn findings(t: &Tenant, id: &str) -> ApiResult<(String, Vec<Finding>)> {
    let scan = find(t, id)?;
    if scan.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    Ok((scan.project, t.store.result(id)?.findings))
}

async fn show(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Json<View>> {
    let (project, findings) = findings(&t, &id)?;
    Ok(Json(view(&t.store.checklist(&project)?, &findings)))
}

#[derive(Deserialize)]
struct Change {
    id: String,
    status: Review,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
struct Changes {
    items: Vec<Change>,
}

/// Sets the listed items; the others keep what they have.
async fn update(
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<Changes>,
) -> ApiResult<(Extension<AuditDetail>, Json<View>)> {
    let (project, findings) = findings(&t, &id)?;
    if body.items.iter().any(|c| !known(&c.id)) {
        return Err(bad("未知的检查项"));
    }
    if body.items.iter().any(|c| c.note.len() > MAX_NOTE) {
        return Err(bad("审计笔记过长"));
    }
    let detail: Vec<String> = body
        .items
        .iter()
        .map(|c| format!("{}={}", c.id, c.status.id()))
        .collect();
    let marks = t.store.change_checklist(&project, |all| {
        for change in body.items {
            let mark = Mark {
                status: change.status,
                note: change.note,
                by: actor.name.clone(),
                at: store::now(),
            };
            all.insert(change.id, mark);
        }
        all.clone()
    })?;
    let detail: String = detail.join(" ").chars().take(600).collect();
    Ok((
        Extension(AuditDetail(detail)),
        Json(view(&marks, &findings)),
    ))
}
