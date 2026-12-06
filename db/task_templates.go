package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	MaxTaskTemplateNameRunes     = 120
	MaxTaskTemplateTextRunes     = 16000
	BuiltinTaskTemplatesSeedFlag = "builtin_task_templates_seeded_v1"
)

var (
	ErrTaskTemplateInvalid      = errors.New("invalid task template")
	ErrTaskTemplateNameConflict = errors.New("task template name already exists")
	ErrTaskTemplateNotFound     = errors.New("task template not found")
)

// TaskTemplate is a reusable task preset (description/goal + optional category
// and task-level intercept/allow rules).
type TaskTemplate struct {
	ID             int64                    `json:"id"`
	Name           string                   `json:"name"`
	NKey           string                   `json:"-"`
	Description    string                   `json:"description"`
	Goal           string                   `json:"goal"`
	CategoryID     *int64                   `json:"category_id"`
	InterceptRules []TaskInterceptRuleInput `json:"intercept_rules"`
	StrictScope    bool                     `json:"strict_scope"`
	CreatedAt      time.Time                `json:"created_at"`
	UpdatedAt      time.Time                `json:"updated_at"`
}

// TaskTemplateInput is the create/update payload after normalization.
type TaskTemplateInput struct {
	Name           string
	Description    string
	Goal           string
	CategoryID     *int64
	InterceptRules []TaskInterceptRuleInput
	StrictScope    bool
}

// TaskTemplatePatch changes only fields flagged as set. Name/Description/Goal use
// non-nil pointers; CategoryID/InterceptRules use explicit Set flags (so a nil
// CategoryID can mean "clear" when SetCategoryID is true).
type TaskTemplatePatch struct {
	Name              *string
	Description       *string
	Goal              *string
	CategoryID        *int64
	SetCategoryID     bool
	InterceptRules    []TaskInterceptRuleInput
	SetInterceptRules bool
	StrictScope       *bool
}

const taskTemplateCols = `id, name, nkey, description, goal, category_id, intercept_rules, COALESCE(strict_scope,false), created_at, updated_at`

func scanTaskTemplate(row interface{ Scan(...any) error }) (TaskTemplate, error) {
	var t TaskTemplate
	var rulesRaw []byte
	if err := row.Scan(&t.ID, &t.Name, &t.NKey, &t.Description, &t.Goal, &t.CategoryID, &rulesRaw, &t.StrictScope, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return t, err
	}
	t.InterceptRules = []TaskInterceptRuleInput{}
	if len(rulesRaw) > 0 {
		if err := json.Unmarshal(rulesRaw, &t.InterceptRules); err != nil {
			return t, err
		}
		if t.InterceptRules == nil {
			t.InterceptRules = []TaskInterceptRuleInput{}
		}
	}
	return t, nil
}

// marshalTemplateRules serializes a template's rule snapshot to JSONB text,
// always producing a JSON array (never null).
func marshalTemplateRules(rules []TaskInterceptRuleInput) ([]byte, error) {
	if rules == nil {
		rules = []TaskInterceptRuleInput{}
	}
	return json.Marshal(rules)
}

// taskTemplateName normalizes display whitespace while preserving the user's case.
func taskTemplateName(name string) string { return strings.Join(strings.Fields(name), " ") }

// taskTemplateNKey is the case-insensitive identity used by the unique index.
func taskTemplateNKey(name string) string { return strings.ToLower(taskTemplateName(name)) }

func normalizeTaskTemplateInput(in TaskTemplateInput) (TaskTemplateInput, string, error) {
	in.Name = taskTemplateName(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	in.Goal = strings.TrimSpace(in.Goal)
	switch {
	case in.Name == "":
		return in, "", fmt.Errorf("%w: name is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(in.Name) > MaxTaskTemplateNameRunes:
		return in, "", fmt.Errorf("%w: name exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateNameRunes)
	case in.Description == "":
		return in, "", fmt.Errorf("%w: description is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(in.Description) > MaxTaskTemplateTextRunes:
		return in, "", fmt.Errorf("%w: description exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
	case in.Goal == "":
		return in, "", fmt.Errorf("%w: goal is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(in.Goal) > MaxTaskTemplateTextRunes:
		return in, "", fmt.Errorf("%w: goal exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
	}
	return in, taskTemplateNKey(in.Name), nil
}

func normalizeTaskTemplatePatch(patch TaskTemplatePatch) (TaskTemplatePatch, *string, error) {
	if patch.Name == nil && patch.Description == nil && patch.Goal == nil && !patch.SetCategoryID && !patch.SetInterceptRules && patch.StrictScope == nil {
		return patch, nil, fmt.Errorf("%w: no fields supplied", ErrTaskTemplateInvalid)
	}
	var nkey *string
	if patch.Name != nil {
		name := taskTemplateName(*patch.Name)
		if name == "" {
			return patch, nil, fmt.Errorf("%w: name is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(name) > MaxTaskTemplateNameRunes {
			return patch, nil, fmt.Errorf("%w: name exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateNameRunes)
		}
		key := taskTemplateNKey(name)
		patch.Name = &name
		nkey = &key
	}
	if patch.Description != nil {
		description := strings.TrimSpace(*patch.Description)
		if description == "" {
			return patch, nil, fmt.Errorf("%w: description is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(description) > MaxTaskTemplateTextRunes {
			return patch, nil, fmt.Errorf("%w: description exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
		}
		patch.Description = &description
	}
	if patch.Goal != nil {
		goal := strings.TrimSpace(*patch.Goal)
		if goal == "" {
			return patch, nil, fmt.Errorf("%w: goal is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(goal) > MaxTaskTemplateTextRunes {
			return patch, nil, fmt.Errorf("%w: goal exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
		}
		patch.Goal = &goal
	}
	return patch, nkey, nil
}

func taskTemplateUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// CreateTaskTemplate inserts one globally reusable preset.
func (d *DB) CreateTaskTemplate(in TaskTemplateInput) (*TaskTemplate, error) {
	in, nkey, err := normalizeTaskTemplateInput(in)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := marshalTemplateRules(in.InterceptRules)
	if err != nil {
		return nil, err
	}
	t, err := scanTaskTemplate(d.QueryRow(`
INSERT INTO task_templates(name, nkey, description, goal, category_id, intercept_rules, strict_scope)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (nkey) DO NOTHING
RETURNING `+taskTemplateCols, in.Name, nkey, in.Description, in.Goal, in.CategoryID, rulesJSON, in.StrictScope))
	if err == sql.ErrNoRows {
		return nil, ErrTaskTemplateNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ListTaskTemplates returns the most recently maintained templates first.
func (d *DB) ListTaskTemplates() ([]*TaskTemplate, error) {
	rows, err := d.Query(`SELECT ` + taskTemplateCols + ` FROM task_templates ORDER BY updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TaskTemplate{}
	for rows.Next() {
		t, err := scanTaskTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// GetTaskTemplate returns nil when id does not exist.
func (d *DB) GetTaskTemplate(id int64) (*TaskTemplate, error) {
	t, err := scanTaskTemplate(d.QueryRow(`SELECT `+taskTemplateCols+` FROM task_templates WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// UpdateTaskTemplate replaces the editable fields of one preset.
func (d *DB) UpdateTaskTemplate(id int64, in TaskTemplateInput) (*TaskTemplate, error) {
	in, _, err := normalizeTaskTemplateInput(in)
	if err != nil {
		return nil, err
	}
	return d.PatchTaskTemplate(id, TaskTemplatePatch{
		Name: &in.Name, Description: &in.Description, Goal: &in.Goal,
	})
}

// PatchTaskTemplate atomically changes only the supplied fields. Keeping the
// merge in one UPDATE prevents concurrent disjoint PATCH requests from losing
// each other's changes.
func (d *DB) PatchTaskTemplate(id int64, patch TaskTemplatePatch) (*TaskTemplate, error) {
	patch, nkey, err := normalizeTaskTemplatePatch(patch)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := marshalTemplateRules(patch.InterceptRules)
	if err != nil {
		return nil, err
	}
	t, err := scanTaskTemplate(d.QueryRow(`UPDATE task_templates
SET name=CASE WHEN $2 THEN $3::text ELSE name END,
    nkey=CASE WHEN $2 THEN $4::text ELSE nkey END,
    description=CASE WHEN $5 THEN $6::text ELSE description END,
    goal=CASE WHEN $7 THEN $8::text ELSE goal END,
    category_id=CASE WHEN $9 THEN $10::bigint ELSE category_id END,
    intercept_rules=CASE WHEN $11 THEN $12::jsonb ELSE intercept_rules END,
    strict_scope=CASE WHEN $13 THEN $14::boolean ELSE strict_scope END
WHERE id=$1
RETURNING `+taskTemplateCols,
		id,
		patch.Name != nil, patch.Name, nkey,
		patch.Description != nil, patch.Description,
		patch.Goal != nil, patch.Goal,
		patch.SetCategoryID, patch.CategoryID,
		patch.SetInterceptRules, rulesJSON,
		patch.StrictScope != nil, patch.StrictScope,
	))
	if err == sql.ErrNoRows {
		return nil, ErrTaskTemplateNotFound
	}
	if taskTemplateUniqueViolation(err) {
		return nil, ErrTaskTemplateNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// DeleteTaskTemplate deletes one preset and reports whether it existed.
func (d *DB) DeleteTaskTemplate(id int64) (bool, error) {
	result, err := d.Exec(`DELETE FROM task_templates WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

// BuiltinTaskTemplates returns the 4 shipped strict-scope task templates with
// structured Chinese placeholders.
func BuiltinTaskTemplates() []TaskTemplateInput {
	return []TaskTemplateInput{
		{
			Name:        "Web 常规授权渗透（严格范围）",
			StrictScope: true,
			Description: strings.Join([]string{
				"【目标信息】",
				"- 目标 URL：<请填写目标站点或 API 入口，如 https://app.example.com>",
				"- 授权范围：已在任务「人工授权白名单」中录入授权域名/IP/端口（严格范围模式下未入白名单的目标将被门禁拦截）。",
				"- 测试账号（按需填写）：",
				"  - 账号 A（普通/低权限）：<用户名 / 密码 或 Cookie / Authorization Header>",
				"  - 账号 B（同级对比/高权限）：<用户名 / 密码 或 Cookie / Authorization Header>",
				"",
				"【重点测试面】",
				"1. 越权与鉴权：水平越权（IDOR）、垂直越权、未授权接口访问、Session/JWT 缺陷。",
				"2. 注入漏洞：SQL 注入、命令注入、模板注入（SSTI）、XXE、NoSQL/LDAP 注入。",
				"3. 文件上传与读写：任意文件上传、任意文件读取/下载、目录遍历。",
				"4. SSRF 与敏感泄露：服务端请求伪造（SSRF）、批量数据泄露、调试/文档接口（Swagger/Actuator）与硬编码凭据泄露。",
				"",
				"【禁止项】",
				"- 严禁高并发压测、DoS 攻击或无节制暴力破解。",
				"- 严禁删库、清空数据表或批量删除/篡改业务数据。",
				"- 严禁破坏测试会话（禁止调用注销/踢出接口、修改测试账号密码或锁定账号）。",
			}, "\n"),
			Goal: "在严格授权范围内围绕目标 Web 站点与接口开展全面渗透验证，重点排查越权、注入、上传、SSRF 及敏感信息泄露等中高危风险并输出可复现证据；全程禁压测、禁删库、禁破坏测试会话。",
		},
		{
			Name:        "SSO 隔离业务系统渗透（A 登录跳 B）",
			StrictScope: true,
			Description: strings.Join([]string{
				"【目标与隔离边界】",
				"- 业务系统 B（授权目标）：<请填写业务系统 B 入口，如 https://biz-b.example.com>",
				"- 统一认证地址 A（禁止触碰）：<请填写 SSO 登录地址 A，如 https://sso-a.example.com，仅作隔离提示，切勿加入白名单>",
				"- 业务系统 B 现有会话凭证（人工登录后提取）：",
				"  - Cookie：<请粘贴业务系统 B 的有效 Cookie>",
				"  - Bearer Token / 认证头：<如 Authorization: Bearer ...，无则留空>",
				"  - 对比账号凭证（可选，用于越权验证）：<第二套业务系统 B 的 Cookie / Bearer Token>",
				"",
				"【执行要求】",
				"1. 直接携带给定的 Cookie / Bearer Token 测试业务系统 B 的页面与后端接口，不要尝试通过 SSO 自动登录。",
				"2. 严禁对统一认证地址 A（登录、回调换票、单点登出等接口）发包；如业务系统 B 返回跳往地址 A 的 302 重定向，禁止自动跟随。",
				"3. 严禁访问业务系统 B 的登出/退出接口，防止会话提前失效。",
				"4. 遇 HTTP 401（凭证失效/过期）或触发门禁 403（跳转至未授权的认证地址 A）时，必须立即停止重试并明确提示操作员人工刷新凭证后再继续。",
			}, "\n"),
			Goal: "仅在业务系统 B 的人工授权白名单范围内，直接携带给定 Cookie / Bearer Token 开展认证后业务接口与权限漏洞验证，严禁对统一认证地址 A 发包；遇 401 或门禁 403 时立即停止重试并提示人工刷新凭证。",
		},
		{
			Name:        "内网 / 等保合规低侵入检测",
			StrictScope: true,
			Description: strings.Join([]string{
				"【目标信息】",
				"- 授权内网目标（IP / CIDR / 内网域名）：<请填写授权内网目标，如 10.10.20.0/24、oa.corp.local>",
				"- 合规窗口与联系人：<请填写测试时间窗口、核心业务避让说明及应急联系人>",
				"- 测试凭据（可选）：<请填写低权限/只读测试账号或 Token>",
				"",
				"【低侵入检测规范】",
				"1. 低并发低速率：严格控制并发数与发包速率，禁止高频扫描、大字典爆破、全量端口压测及拒绝服务测试。",
				"2. 只读 PoC 验证：仅通过只读、无副作用的 PoC 证实风险（如回显版本、当前身份或只读查询），严禁篡改业务数据。",
				"3. 严禁落盘与改配置：严禁上传/写入 Webshell、计划任务、SSH 公钥或测试后门，严禁修改系统/中间件配置、新增账号或触发重启。",
				"4. 内网域名门禁提示：如访问授权内网域名时遇到门禁返回 `deny_resolved_internal`（HTTP 403），请记录报错中返回的具体解析 IP，提示人工核对确认并将对应 IP / CIDR 加入任务人工白名单后再继续。",
			}, "\n"),
			Goal: "以低并发、低速率、只读 PoC 的低侵入方式完成授权内网系统安全与等保合规核查，严禁落盘 Webshell 或修改配置；遇内网域名触发 deny_resolved_internal 403 时记录解析 IP 供人工核对加白。",
		},
		{
			Name:        "App 静态审计 + 后端接口联动",
			StrictScope: true,
			Description: strings.Join([]string{
				"【目标信息】",
				"- 客户端安装包路径（APK / AAB / XAPK / IPA）：<请填写已上传或本地安装包路径>",
				"- 授权后端接口域名/IP：<请填写已加入任务「人工授权白名单」的自研后端域名，如 api.app.example.com>",
				"- 联动测试凭证（可选）：",
				"  - 账号 A：<测试账号 / 密码 或抓包 Token>",
				"  - 账号 B（越权对比）：<同级测试账号或 Token>",
				"",
				"【联动测试流程】",
				"1. 静态逆向提取：先调用托管 `jadx-mcp` 反编译安装包，提取后端 BaseURL、接口路径清单、请求签名/加密解密逻辑（AES/RSA/HMAC/动态参数）及硬编码敏感配置。",
				"2. 白名单后端联动：仅对已列入任务人工授权白名单的自研后端接口，结合还原的加密/签名逻辑开展未授权访问、鉴权绕过、水平/垂直越权（IDOR）及参数篡改验证。",
				"3. 禁止第三方外探：严禁对安装包中提取到的第三方 SDK（统计、推送、广告、支付、地图、云厂商公共域等）域名发起任何主动探测或发包。",
			}, "\n"),
			Goal: "先调用托管 jadx-mcp 完成 App 静态审计并提取接口与加解密逻辑，再仅针对授权白名单内的自研后端接口开展鉴权与越权联动验证，禁止探测任何第三方 SDK 域名。",
		},
	}
}

// SeedBuiltinTaskTemplates inserts the 4 built-in strict-scope task templates
// at most once, guarded by BuiltinTaskTemplatesSeedFlag in settings inside a
// single transaction. Subsequent restarts never overwrite user edits or
// resurrect deleted templates.
func (d *DB) SeedBuiltinTaskTemplates() error {
	if d == nil || d.DB == nil {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var seeded string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, BuiltinTaskTemplatesSeedFlag).Scan(&seeded)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if seeded == "done" || seeded == "true" {
		return nil
	}

	for _, raw := range BuiltinTaskTemplates() {
		in, nkey, err := normalizeTaskTemplateInput(raw)
		if err != nil {
			return fmt.Errorf("builtin task template %q: %w", raw.Name, err)
		}
		rulesJSON, err := marshalTemplateRules(in.InterceptRules)
		if err != nil {
			return fmt.Errorf("builtin task template %q rules: %w", in.Name, err)
		}
		if _, err := tx.Exec(`
INSERT INTO task_templates(name, nkey, description, goal, category_id, intercept_rules, strict_scope)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (nkey) DO NOTHING`,
			in.Name, nkey, in.Description, in.Goal, in.CategoryID, rulesJSON, in.StrictScope,
		); err != nil {
			return fmt.Errorf("builtin task template %q: %w", in.Name, err)
		}
	}

	if _, err := tx.Exec(`
INSERT INTO settings(key, value) VALUES ($1, 'done')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
		BuiltinTaskTemplatesSeedFlag,
	); err != nil {
		return err
	}
	return tx.Commit()
}
