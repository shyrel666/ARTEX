package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Task is a row in the task registry (1:1 with an exploration).
type Task struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"` // 可选任务名称;空=未命名
	CategoryID    *int64     `json:"category_id,omitempty"`
	CategoryName  string     `json:"category_name,omitempty"`
	Pinned        bool       `json:"pinned"`
	PinnedAt      *time.Time `json:"pinned_at,omitempty"`
	Description   string     `json:"description"`
	Goal          string     `json:"goal"`
	ExplorationID int64      `json:"exploration_id"`
	Status        string     `json:"status"`
	Paused        bool       `json:"paused"`
	Queued        bool       `json:"queued"`
	QueuedAt      *time.Time `json:"queued_at,omitempty"`
	QueueMode     string     `json:"queue_mode,omitempty"`
	LLMProfileID  *int64     `json:"llm_profile_id,omitempty"`
	// Task-level ordered LLM chain. LLMProfileID remains the compatibility alias
	// for ActiveLLMProfileID while older API clients still send one profile id.
	LLMProfileIDs      []int64    `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID *int64     `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64      `json:"-"`
	LLMFailoverState   string     `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string     `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []int64    `json:"source_task_ids,omitempty"`
	CompanyIDs         []int64    `json:"company_ids,omitempty"`
	ParentRef          string     `json:"parent_ref,omitempty"` // 父任务 id(编排 spawn 记录;空=顶层)
	CreatedAt          time.Time  `json:"created_at"`
	CompletedAt        *time.Time `json:"completed_at,omitempty"` // 进入终态(done/failed/timeout)的时刻;非终态为 nil
	// 任务级超时(见 docs/任务级超时与收尾设计.md)。
	TimeoutSeconds int        `json:"timeout_seconds"`        // 0=不限时
	FirstRunAt     *time.Time `json:"first_run_at,omitempty"` // 首次真正开始运行的时刻(非 created_at);nil=尚未运行
	DeadlineAt     *time.Time `json:"deadline_at,omitempty"`  // = first_run_at + timeout_seconds;nil=不限或未运行
	// planner 心跳触发间隔(秒)：距上轮 plan 结束/任务开始满该值且期间无触发 → 触发一轮。
	// 下限=默认=300(5min)，低于一律抬到 300(在 CreateTask 归一)。见 docs/planner-trigger-impl-plan.md
	PlanHeartbeatSeconds int `json:"plan_heartbeat_seconds"`
	// CoverageEnabled 是「资产覆盖度功能」总开关(默认 true)。false 时：不计算/不展示测试
	// 覆盖度、不自动累积 task_scope(source=auto)、不给 agent 开放 add_task_scope/
	// list_untested_assets、态势里不注入 coverage 块(scope 字段仍保留)。company 关联
	// (task_scope kind=company)与此开关无关，永不受影响。见 db/task_scope.go。
	CoverageEnabled bool `json:"coverage_enabled"`
	// StrictScope 启用任务级严格范围门禁代理（默认 false，保持向后兼容）。
	StrictScope bool `json:"strict_scope"`
	// Stage 3B (S3-4b): persistent planner stall-breaker state.
	PlannerRoundSeq  int64 `json:"planner_round_seq,omitempty"`
	NoProgressRounds int   `json:"no_progress_rounds,omitempty"`
	PendingPause     bool  `json:"pending_pause,omitempty"`
}

// TaskDeleteResult reports optional related-data cleanup performed in the same
// transaction as the task/exploration delete.
type TaskDeleteResult struct {
	AssetsDeleted     int64
	AssetsDetached    int64
	FindingsDeleted   int64
	LLMRecordsDeleted int64
}

// TaskDeletePreparation is produced inside the PostgreSQL deletion transaction
// after asset and anchor writers have been excluded. Prepare callbacks may use
// TrafficHosts to stage an external traffic deletion before PostgreSQL commits.
type TaskDeletePreparation struct {
	ExplorationID int64
	TrafficHosts  []string
}

// IsTerminal reports whether a task status is a terminal (finished) state.
// 单一真源，替换散落各处的 done/failed 硬编码判定。
func IsTerminal(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

// CreateTask creates an exploration + task in one transaction and returns the task.
// timeoutSeconds is the task-level wall-clock budget (0 = 不限时); deadline_at is
// stamped later at first real run (see engine), not here.
// MinPlanHeartbeatSeconds 是 planner 心跳间隔的下限 = 默认 = 10min。
// 低于它(含缺省 0 / 负值 / 误配的小值)一律抬到 10min，防止把 planner 打爆。
const MinPlanHeartbeatSeconds = 600

// MaxTaskSourceCount bounds the amount of live inherited context one task can
// pull into every planner/main-agent prompt. Inheritance is intentionally direct
// only; keeping the fan-in bounded also prevents a single create request from
// multiplying graph and asset-context queries without limit.
const MaxTaskSourceCount = 8

// MaxTaskCompanyCount bounds the number of company asset scopes attached to a
// task. Company scopes are prompt context, and their currently attributed
// assets are snapshotted into the task at creation time.
const MaxTaskCompanyCount = 32

const taskCompanyAssetSource = "company"

var (
	ErrTaskCompanyIDsInvalid = errors.New("invalid task company ids")
	ErrTaskCompanyNotFound   = errors.New("task company not found")
)

// NormalizeTaskCompanyIDs validates IDs and removes duplicates while retaining
// the user's first-seen order.
func NormalizeTaskCompanyIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[int64]struct{}, min(len(ids), MaxTaskCompanyCount))
	normalized := make([]int64, 0, min(len(ids), MaxTaskCompanyCount))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: company id must be positive", ErrTaskCompanyIDsInvalid)
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
		if len(normalized) > MaxTaskCompanyCount {
			return nil, fmt.Errorf("%w: got more than %d unique companies", ErrTaskCompanyIDsInvalid, MaxTaskCompanyCount)
		}
	}
	return normalized, nil
}

func normalizeHeartbeat(sec int) int {
	if sec < MinPlanHeartbeatSeconds {
		return MinPlanHeartbeatSeconds
	}
	return sec
}

func (d *DB) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return d.CreateTaskWithOptions(description, goal, TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

// TaskCreateOptions contains the task data that must be committed atomically
// with the task/exploration row.
type TaskCreateOptions struct {
	Name                 string // 可选任务名称;空=未命名
	CategoryID           *int64
	SourceTaskIDs        []int64
	CompanyIDs           []int64
	LLMProfileIDs        []int64
	TimeoutSeconds       int
	PlanHeartbeatSeconds int
	// CoverageEnabled 是「资产覆盖度功能」开关;nil=默认开(true)，让不关心该开关的创建
	// 路径(编排 spawn、老 API)沿用原行为。仅 web 创建任务时可显式传 false 关闭。
	CoverageEnabled *bool
	// StrictScope 是严格范围门禁开关；nil=默认关(false)。
	StrictScope *bool
	// InterceptRules 是任务级资产拦截规则,创建时随任务在同一事务内写入 task_intercept_rules。
	InterceptRules []TaskInterceptRuleInput
	// InitialManualScopes 是任务创建时在同一事务内写入的 source='manual' task_scope 行
	// （用于创建表单初始白名单与 spawn_task 父任务白名单继承）。
	InitialManualScopes []TaskScope
}

// CreateTaskWithOptions creates an exploration, task, direct source relations,
// and the ordered task LLM chain in one transaction.
func (d *DB) CreateTaskWithOptions(description, goal string, opts TaskCreateOptions) (*Task, error) {
	if len(opts.SourceTaskIDs) > MaxTaskSourceCount {
		return nil, fmt.Errorf("too many source tasks: got %d, maximum is %d", len(opts.SourceTaskIDs), MaxTaskSourceCount)
	}
	companyIDs, err := NormalizeTaskCompanyIDs(opts.CompanyIDs)
	if err != nil {
		return nil, err
	}
	opts.CompanyIDs = companyIDs
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id`, description, goal).Scan(&expID); err != nil {
		return nil, err
	}
	// origin fact: the exploration graph's root, a KindFact node (state='origin')
	// holding the original task description. Goals/intents/findings descend from
	// it, and the seeded target asset is anchored to it as lineage (the asset graph
	// is global and shared, not isolated per task). Being a fact (not a special 'begin' kind) lets every
	// intent uniformly connect to a fact node, including the first ones.
	originPayload, _ := json.Marshal(map[string]any{
		"summary":     "任务起点：" + description + "；目标：" + goal,
		"description": description,
		"goal":        goal,
	})
	if _, err := tx.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2, 0, 'origin', 'system')`, expID, string(originPayload)); err != nil {
		return nil, err
	}
	if opts.TimeoutSeconds < 0 {
		opts.TimeoutSeconds = 0
	}
	opts.PlanHeartbeatSeconds = normalizeHeartbeat(opts.PlanHeartbeatSeconds)
	coverageEnabled := opts.CoverageEnabled == nil || *opts.CoverageEnabled
	strictScope := opts.StrictScope != nil && *opts.StrictScope
	var categoryName string
	if opts.CategoryID != nil {
		if *opts.CategoryID <= 0 {
			return nil, fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
		}
		if err := tx.QueryRow(`SELECT name FROM task_categories WHERE id=$1`, *opts.CategoryID).Scan(&categoryName); err != nil {
			if err == sql.ErrNoRows {
				return nil, ErrTaskCategoryNotFound
			}
			return nil, err
		}
	}
	var active *int64
	if len(opts.LLMProfileIDs) > 0 {
		id := opts.LLMProfileIDs[0]
		active = &id
	}
	t := &Task{
		Name: opts.Name, CategoryID: opts.CategoryID, CategoryName: categoryName,
		Description: description, Goal: goal, ExplorationID: expID,
		LLMProfileID: active, ActiveLLMProfileID: active,
		LLMProfileIDs:  append([]int64(nil), opts.LLMProfileIDs...),
		SourceTaskIDs:  append([]int64(nil), opts.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), opts.CompanyIDs...),
		TimeoutSeconds: opts.TimeoutSeconds, PlanHeartbeatSeconds: opts.PlanHeartbeatSeconds,
		CoverageEnabled: coverageEnabled,
		StrictScope:     strictScope,
	}
	if err := tx.QueryRow(`
INSERT INTO tasks(name, category_id, description, goal, exploration_id, llm_profile_id, active_llm_profile_id, timeout_seconds, plan_heartbeat_seconds, coverage_enabled, strict_scope)
VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10)
RETURNING id, status, paused, created_at`, opts.Name, opts.CategoryID, description, goal, expID, active, opts.TimeoutSeconds, opts.PlanHeartbeatSeconds, coverageEnabled, strictScope).Scan(&t.ID, &t.Status, &t.Paused, &t.CreatedAt); err != nil {
		return nil, err
	}
	if err := insertTaskRelations(tx, t.ID, opts.SourceTaskIDs); err != nil {
		return nil, err
	}
	if err := insertTaskCompanies(tx, t.ID, opts.CompanyIDs); err != nil {
		return nil, err
	}
	if err := insertInitialManualScopes(tx, t.ID, opts.InitialManualScopes); err != nil {
		return nil, err
	}
	if err := insertTaskLLMProfiles(tx, t.ID, opts.LLMProfileIDs); err != nil {
		return nil, err
	}
	if err := insertTaskInterceptRules(tx, t.ID, opts.InterceptRules); err != nil {
		return nil, err
	}
	if len(opts.LLMProfileIDs) == 0 {
		t.LLMFailoverState = "default"
	} else {
		t.LLMFailoverState = "ready"
	}
	return t, tx.Commit()
}

func insertTaskCompanies(tx *sql.Tx, taskID int64, companyIDs []int64) error {
	if len(companyIDs) == 0 {
		return nil
	}
	// Company scope edits rebuild assets.company_id. Serialize the creation-time
	// snapshot with those edits so the task sees one committed attribution state.
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	var inserted int
	err := tx.QueryRow(`
WITH requested(company_id, position) AS (
    SELECT company_id, position
    FROM unnest($2::bigint[]) WITH ORDINALITY AS requested(company_id, position)
), inserted AS (
    INSERT INTO task_scope(task_id, kind, company_id, source, reason)
    SELECT $1, 'company', companies.id, 'manual', '任务创建时关联企业'
    FROM requested
    JOIN companies ON companies.id=requested.company_id
    ORDER BY requested.position
    RETURNING company_id
)
SELECT count(*) FROM inserted`, taskID, companyIDs).Scan(&inserted)
	if err != nil {
		return err
	}
	if inserted != len(companyIDs) {
		return fmt.Errorf("%w: one or more companies do not exist", ErrTaskCompanyNotFound)
	}

	// Updating task_ids fires sync_task_asset_links, which first creates generic
	// source rows. The provenance upsert must therefore run afterwards so the
	// company name and creation-time reason remain visible to operators.
	if _, err := tx.Exec(`
UPDATE assets
SET task_ids=CASE
    WHEN $1=ANY(task_ids) THEN task_ids
    ELSE array_append(task_ids, $1)
END
WHERE company_id=ANY($2::bigint[])`, taskID, companyIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(`
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT $1, asset.id, $3, '任务创建时关联企业：' || company.name
FROM assets asset
JOIN companies company ON company.id=asset.company_id
WHERE asset.company_id=ANY($2::bigint[])
  AND $1=ANY(asset.task_ids)
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=NULL`, taskID, companyIDs, taskCompanyAssetSource); err != nil {
		return err
	}
	return nil
}

func insertInitialManualScopes(tx *sql.Tx, taskID int64, scopes []TaskScope) error {
	if len(scopes) == 0 {
		return nil
	}
	q := taskScopeUpsertQuery("manual")
	for _, ts := range scopes {
		if ts.Kind == "" {
			continue
		}
		var domainVal, netVal, companyVal, valueVal any
		if ts.Domain != "" {
			domainVal = ts.Domain
		}
		if ts.Net != "" {
			netVal = ts.Net
		}
		if ts.CompanyID != nil && *ts.CompanyID > 0 {
			companyVal = *ts.CompanyID
		}
		if ts.Value != "" {
			valueVal = ts.Value
		}
		if _, err := tx.Exec(q, taskID, ts.Kind, companyVal, domainVal, netVal, valueVal, "manual", ts.Reason); err != nil {
			return fmt.Errorf("insert initial manual scope (%s): %w", ts.Kind, err)
		}
	}
	return nil
}

func insertTaskRelations(tx *sql.Tx, taskID int64, sourceIDs []int64) error {
	seen := map[int64]bool{}
	for _, sourceID := range sourceIDs {
		if sourceID <= 0 || sourceID == taskID || seen[sourceID] {
			return fmt.Errorf("invalid or duplicate source task id %d", sourceID)
		}
		seen[sourceID] = true
		res, err := tx.Exec(`INSERT INTO task_relations(task_id, source_task_id)
SELECT $1, id FROM tasks WHERE id=$2 AND deleted_at IS NULL`, taskID, sourceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("source task %d not found", sourceID)
		}
	}
	return nil
}

func insertTaskLLMProfiles(tx *sql.Tx, taskID int64, profileIDs []int64) error {
	seen := map[int64]bool{}
	for position, profileID := range profileIDs {
		if profileID <= 0 || seen[profileID] {
			return fmt.Errorf("invalid or duplicate LLM profile id %d", profileID)
		}
		seen[profileID] = true
		if _, err := tx.Exec(`INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES ($1,$2,$3)`, taskID, profileID, position); err != nil {
			return err
		}
	}
	return nil
}

const taskCols = `id, COALESCE(name,''), category_id,
COALESCE((SELECT category.name FROM task_categories category WHERE category.id=tasks.category_id),''),
description, goal, exploration_id, status, paused, queued, queued_at, COALESCE(queue_mode,''), llm_profile_id, active_llm_profile_id, COALESCE(parent_ref,''), pinned_at, created_at, completed_at, COALESCE(timeout_seconds,0), COALESCE(plan_heartbeat_seconds,300), COALESCE(coverage_enabled,true), COALESCE(strict_scope,false), first_run_at, deadline_at, COALESCE(planner_round_seq,0), COALESCE(no_progress_rounds,0), COALESCE(pending_pause,false)`

func scanTask(sc interface{ Scan(...any) error }) (*Task, error) {
	var t Task
	if err := sc.Scan(&t.ID, &t.Name, &t.CategoryID, &t.CategoryName, &t.Description, &t.Goal, &t.ExplorationID, &t.Status, &t.Paused, &t.Queued, &t.QueuedAt, &t.QueueMode, &t.LLMProfileID, &t.ActiveLLMProfileID, &t.ParentRef, &t.PinnedAt, &t.CreatedAt, &t.CompletedAt, &t.TimeoutSeconds, &t.PlanHeartbeatSeconds, &t.CoverageEnabled, &t.StrictScope, &t.FirstRunAt, &t.DeadlineAt, &t.PlannerRoundSeq, &t.NoProgressRounds, &t.PendingPause); err != nil {
		return nil, err
	}
	t.Pinned = t.PinnedAt != nil
	return &t, nil
}

// SetParentRef records a task's parent task id (编排 agent spawn_task 关联).
func (d *DB) SetParentRef(id int64, parentRef string) error {
	_, err := d.Exec(`UPDATE tasks SET parent_ref=NULLIF($2,'') WHERE id=$1`, id, parentRef)
	return err
}

// SetTaskStrictScope updates tasks.strict_scope for a live task.
func (d *DB) SetTaskStrictScope(id int64, strict bool) error {
	res, err := d.Exec(`UPDATE tasks SET strict_scope=$2 WHERE id=$1 AND deleted_at IS NULL`, id, strict)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ListTasks returns alive tasks with pinned tasks first, then newest ids.
func (d *DB) ListTasks() ([]*Task, error) {
	// id 是 BIGSERIAL，同一时刻创建的任务也有稳定且唯一的顺序。
	rows, err := d.Query(`SELECT ` + taskCols + ` FROM tasks WHERE deleted_at IS NULL
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := d.hydrateTasksContext(out); err != nil {
		return nil, err
	}
	return out, nil
}

// TaskPatch updates task list metadata without changing execution state.
type TaskPatch struct {
	Name   *string
	Pinned *bool
}

// UpdateTask applies a partial task name/pin mutation and returns the updated row.
// Re-pinning an already pinned task preserves its original position.
func (d *DB) UpdateTask(id int64, patch TaskPatch) (*Task, error) {
	task, err := scanTask(d.QueryRow(`UPDATE tasks SET
	name = CASE WHEN $2::boolean THEN $3 ELSE name END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END
WHERE id=$1 AND deleted_at IS NULL
RETURNING `+taskCols, id, patch.Name != nil, patch.Name, patch.Pinned))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return task, nil
}

// GetTask returns one alive task (nil if not found/deleted).
func (d *DB) GetTask(id int64) (*Task, error) {
	t, err := scanTask(d.QueryRow(`SELECT `+taskCols+` FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id))
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return nil, nil
		}
		return nil, err
	}
	if err := d.hydrateTaskContext(t); err != nil {
		return nil, err
	}
	return t, nil
}

// SetPaused persists a task's paused flag.
func (d *DB) SetPaused(id int64, paused bool) error {
	_, err := d.Exec(`UPDATE tasks SET paused=$1 WHERE id=$2`, paused, id)
	return err
}

// Enqueue places a task at the tail of the persistent admission queue. Repeating
// the operation while it is already queued keeps its original FIFO position.
func (d *DB) Enqueue(id int64, mode string) error {
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	_, err := d.Exec(`UPDATE tasks
SET queued=true,
    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
    queue_mode=CASE
        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
        ELSE 'resume'
    END
WHERE id=$1`, id, mode)
	return err
}

// Dequeue removes the concurrency hold. clearMode is false when a user pauses a
// queued task, preserving whether its next admission must bootstrap or resume.
func (d *DB) Dequeue(id int64, clearMode bool) error {
	_, err := d.Exec(`UPDATE tasks
SET queued=false,
    queued_at=NULL,
    queue_mode=CASE WHEN $2 THEN '' ELSE queue_mode END
WHERE id=$1`, id, clearMode)
	return err
}

// SetQueued is the compatibility helper used by older callers and tests. New
// scheduling code should use Enqueue/Dequeue so FIFO metadata is explicit.
func (d *DB) SetQueued(id int64, queued bool) error {
	if queued {
		return d.Enqueue(id, "bootstrap")
	}
	return d.Dequeue(id, true)
}

// SetStatus updates a task's lifecycle status. Entering a terminal state
// (done/failed/timeout) stamps completed_at once (COALESCE keeps the first stamp
// stable); moving back to a non-terminal state clears it, so a re-run has no stale
// finish time.
func (d *DB) SetStatus(id int64, status string) error {
	_, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = CASE WHEN $1 IN ('done','failed','timeout') THEN COALESCE(completed_at, now()) ELSE NULL END
 WHERE id = $2`, status, id)
	return err
}

// SetTerminalStatusGuarded sets a terminal status only when the task is NOT already
// terminal, so a completed↔timeout race resolves to the first writer (won=true).
// Returns won=false (no error) when another terminal status already stuck — the
// caller then leaves it alone. Non-terminal transitions / re-run still use SetStatus.
func (d *DB) SetTerminalStatusGuarded(id int64, status string) (won bool, err error) {
	return d.setTerminalStatusGuarded(context.Background(), id, status, false)
}

// CompleteActiveTask commits a normal completion only after bootstrap and while the task is active.
func (d *DB) CompleteActiveTask(ctx context.Context, id int64) (bool, error) {
	return d.setTerminalStatusGuarded(ctx, id, "done", true)
}

// CompleteActiveTaskWhenDrained commits status='done' only when the task is active
// (not paused, not pending_pause, not queued, not terminal) AND inside the same
// tasks FOR UPDATE transaction there are neither open goals nor open/running intents.
// Used for mixed/non-met goal completions (concluded_none / exhausted) and goalless
// convergence so concurrent goal additions/edits or active workers never race completion.
func (d *DB) CompleteActiveTaskWhenDrained(ctx context.Context, id int64) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var expID int64
	err = tx.QueryRowContext(ctx, `
SELECT exploration_id FROM tasks
 WHERE id = $1 AND deleted_at IS NULL
   AND status IN ('created','running')
   AND archived_at IS NULL
   AND NOT paused AND NOT COALESCE(pending_pause, false)
   AND NOT queued AND queue_mode IS DISTINCT FROM 'bootstrap'
 FOR UPDATE`, id).Scan(&expID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	var lockedExp int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM explorations WHERE id = $1 FOR KEY SHARE`, expID).Scan(&lockedExp); err != nil {
		return false, err
	}

	var hasOpenGoalOrActiveIntent bool
	if err := tx.QueryRowContext(ctx, `
SELECT EXISTS(
  SELECT 1 FROM exploration_nodes
   WHERE exploration_id = $1
     AND ((kind = 'goal' AND state = 'open')
          OR (kind = 'intent' AND state IN ('open','running')))
)`, expID).Scan(&hasOpenGoalOrActiveIntent); err != nil {
		return false, err
	}
	if hasOpenGoalOrActiveIntent {
		return false, nil
	}

	res, err := tx.ExecContext(ctx, `
UPDATE tasks
   SET status = 'done',
       completed_at = COALESCE(completed_at, now())
 WHERE id = $1 AND status IN ('created','running')`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	return true, tx.Commit()
}

func (d *DB) setTerminalStatusGuarded(ctx context.Context, id int64, status string, activeOnly bool) (bool, error) {
	res, err := d.ExecContext(ctx, `
UPDATE tasks
   SET status = $1,
       completed_at = COALESCE(completed_at, now())
 WHERE id = $2 AND deleted_at IS NULL AND status NOT IN ('done','failed','timeout')
   AND (NOT $3 OR (status IN ('created','running') AND archived_at IS NULL
                   AND NOT paused AND NOT queued AND queue_mode IS DISTINCT FROM 'bootstrap'))`, status, id, activeOnly)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// StampFirstRun records a task's first-real-run moment and computes its absolute
// deadline (= now + timeoutSeconds). Idempotent: only stamps when first_run_at is
// still NULL, so restarts / re-entries keep the original clock. timeoutSeconds<=0
// leaves deadline_at NULL (不限时). Returns the resulting deadline (nil = 不限/未变).
func (d *DB) StampFirstRun(id int64, timeoutSeconds int) (*time.Time, error) {
	var deadline *time.Time
	err := d.QueryRow(`
UPDATE tasks
   SET first_run_at = COALESCE(first_run_at, now()),
       deadline_at  = CASE
           WHEN first_run_at IS NOT NULL THEN deadline_at            -- 已盖过章：不动
           WHEN $2 > 0 THEN now() + make_interval(secs => $2)
           ELSE NULL END
 WHERE id = $1
 RETURNING deadline_at`, id, timeoutSeconds).Scan(&deadline)
	return deadline, err
}

// DeleteTask preserves the historical behavior: remove the task and its
// exploration subgraph while retaining global assets.
func (d *DB) DeleteTask(id int64) error {
	_, err := d.DeleteTaskCascade(id, false, false)
	return err
}

// DeleteTaskCascade hard-deletes a task and its exploration subgraph
// (nodes/edges/activity via ON DELETE CASCADE). Optional standalone findings and
// assets owned only by this task are deleted in the same transaction; shared
// assets are retained and only have this task id detached. deleteLLMRecords is
// optional to preserve callers of the original two-option API.
func (d *DB) DeleteTaskCascade(id int64, deleteAssets, deleteFindings bool, deleteLLMRecords ...bool) (TaskDeleteResult, error) {
	deleteRecords := len(deleteLLMRecords) > 0 && deleteLLMRecords[0]
	return d.DeleteTaskCascadePrepared(id, deleteAssets, deleteFindings, deleteRecords, nil)
}

// DeleteTaskCascadePrepared coordinates reversible external deletion with the
// PostgreSQL cascade. When prepare is non-nil, host ownership is resolved and
// prepare is invoked inside this transaction while asset and anchor writers are
// excluded. The locks remain held through commit, closing the window where a
// host could become shared after its traffic had already been staged.
//
// prepare must only stage reversible work. Any returned error or later database
// error rolls PostgreSQL back; the caller remains responsible for rolling back
// external work that its callback staged successfully.
func (d *DB) DeleteTaskCascadePrepared(
	id int64,
	deleteAssets, deleteFindings, deleteLLMRecords bool,
	prepare func(TaskDeletePreparation) error,
) (TaskDeleteResult, error) {
	var result TaskDeleteResult
	tx, err := d.Begin()
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1 FOR UPDATE`, id).Scan(&expID); err != nil {
		if err == sql.ErrNoRows {
			return result, nil // already gone
		}
		return result, err
	}

	// SHARE ROW EXCLUSIVE conflicts with every INSERT/UPDATE/DELETE on these
	// tables and with another coordinated deletion. Taking both in one fixed order
	// prevents phantoms (a distinct asset row for the same host) as well as new
	// ownership/anchor references until the deletion transaction commits.
	if deleteAssets || prepare != nil {
		if _, err := tx.Exec(`LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return result, err
		}
	}
	if prepare != nil {
		hosts, err := hostsForTaskDeletion(tx, id, expID)
		if err != nil {
			return result, err
		}
		if err := prepare(TaskDeletePreparation{
			ExplorationID: expID,
			TrafficHosts:  hosts,
		}); err != nil {
			return result, err
		}
	}
	if deleteAssets {
		// Ownership is the union of explicit task_ids and this exploration's anchors.
		// An asset is deletable only when no other live task references it through
		// either mechanism. This covers legacy anchor-only seeds without destroying
		// evidence anchored by another task.
		res, err := tx.Exec(`
WITH candidate_assets AS (
  SELECT id FROM assets WHERE $1 = ANY(task_ids)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=$2
),
deletable AS (
  SELECT a.id
  FROM assets a
  JOIN candidate_assets c ON c.id=a.id
  WHERE NOT EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) AND NOT EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
  )
)
DELETE FROM assets a USING deletable d WHERE a.id=d.id`, id, expID)
		if err != nil {
			return result, err
		}
		result.AssetsDeleted, _ = res.RowsAffected()

		res, err = tx.Exec(`UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE $1 = ANY(task_ids)`, id)
		if err != nil {
			return result, err
		}
		result.AssetsDetached, _ = res.RowsAffected()
	}
	if deleteFindings {
		res, err := tx.Exec(`DELETE FROM findings WHERE task_id = $1`, id)
		if err != nil {
			return result, err
		}
		result.FindingsDeleted, _ = res.RowsAffected()
	}
	if deleteLLMRecords {
		res, err := tx.Exec(`DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(id, 10))
		if err != nil {
			return result, err
		}
		result.LLMRecordsDeleted, _ = res.RowsAffected()
	}
	// llm_usage (the token metering ledger) is intentionally NOT deleted with the
	// task — it is kept as historical accounting even after the task is gone.
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1`, id); err != nil {
		return result, err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return result, err
	}
	return result, tx.Commit()
}

// =====================================================================
// Stage 3B (S3-4b): Deadlock-free single-point Planner progress settlement
// =====================================================================

const (
	PlannerStallWarnRounds  = 3
	PlannerStallPauseRounds = 6
	MaxCausalDeepeningHops  = 3
)

// PlannerProgressFingerprint is the monotonic read-only progress baseline stored
// in tasks.planner_progress_fp and updated exclusively at FinishPlannerRound
// (and refreshed under tasks FOR UPDATE on Resume).
type PlannerProgressFingerprint struct {
	FindingsCount               int64 `json:"findings_count"`
	VisibleAssetsCount          int64 `json:"visible_assets_count"`
	ConcludedGoalsCount         int64 `json:"concluded_goals_count"`
	NonOriginCoveredAssetsCount int64 `json:"non_origin_covered_assets_count"`
	CausalChainProgressMaxID    int64 `json:"causal_chain_progress_max_id"`
	LastMaxFactID               int64 `json:"last_max_fact_id"`
	CausalHops                  int   `json:"causal_hops"`
}

// PlannerRoundCommit carries the intents emitted during one completed Planner round.
type PlannerRoundCommit struct {
	AddedIntentIDs []int64
}

// PlannerRoundOutcome classifies how FinishPlannerRound settled the round.
type PlannerRoundOutcome string

const (
	PlannerOutcomeAdvanced        PlannerRoundOutcome = "advanced"
	PlannerOutcomeWaitingInflight PlannerRoundOutcome = "waiting_inflight"
	PlannerOutcomeExemptCausal    PlannerRoundOutcome = "exempt_causal_chain"
	PlannerOutcomeNoProgress      PlannerRoundOutcome = "no_progress"
	PlannerOutcomeSkipped         PlannerRoundOutcome = "skipped"
)

// PlannerProgress is the committed result of FinishPlannerRound.
type PlannerProgress struct {
	RoundSeq         int64                      `json:"round_seq"`
	Outcome          PlannerRoundOutcome        `json:"outcome"`
	NoProgressRounds int                        `json:"no_progress_rounds"`
	ShouldWarn       bool                       `json:"should_warn"`
	PendingPause     bool                       `json:"pending_pause"`
	Fingerprint      PlannerProgressFingerprint `json:"fingerprint"`
}

// ReadTaskPlannerState reads the persisted stall-breaker state of taskID without locks.
func (d *DB) ReadTaskPlannerState(ctx context.Context, taskID int64) (roundSeq int64, noProgressRounds int, pendingPause bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	err = d.QueryRowContext(ctx, `
SELECT COALESCE(planner_round_seq, 0),
       COALESCE(no_progress_rounds, 0),
       COALESCE(pending_pause, false)
  FROM tasks
 WHERE id = $1 AND deleted_at IS NULL`, taskID).Scan(&roundSeq, &noProgressRounds, &pendingPause)
	return
}

// SnapshotPlannerBaselineTx computes a fresh PlannerProgressFingerprint inside tx
// (caller MUST already hold tasks FOR UPDATE to obey global lock ordering).
func (d *DB) SnapshotPlannerBaselineTx(ctx context.Context, tx *sql.Tx, taskID, expID int64) (PlannerProgressFingerprint, error) {
	macro, _, curMaxFactID, err := computePlannerMacroSnapshotTx(ctx, tx, taskID, expID)
	if err != nil {
		return PlannerProgressFingerprint{}, err
	}
	macro.LastMaxFactID = curMaxFactID
	macro.CausalChainProgressMaxID = curMaxFactID
	macro.CausalHops = 0
	return macro, nil
}

func computePlannerMacroSnapshotTx(ctx context.Context, tx *sql.Tx, taskID, expID int64) (fp PlannerProgressFingerprint, runningIntents int, maxFactID int64, err error) {
	if err = tx.QueryRowContext(ctx, `
SELECT GREATEST(
  (SELECT COUNT(*) FROM findings WHERE task_id = $1),
  (SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id = $2 AND kind = 'finding' AND state = 'confirmed')
)`, taskID, expID).Scan(&fp.FindingsCount); err != nil {
		return
	}

	if err = tx.QueryRowContext(ctx, `WITH `+taskAssetTargetCTE+`,
covered AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE ea.asset_id IN (SELECT id FROM target)
    AND en.exploration_id = $2
    AND (
      (en.kind = 'fact' AND en.state <> 'origin' AND en.state <> 'dismissed'
       AND COALESCE(en.payload->>'confidence', 'observed') = 'observed')
      OR (en.kind = 'finding' AND en.state = 'confirmed')
    )
)
SELECT (SELECT COUNT(*) FROM target), (SELECT COUNT(*) FROM covered)`, taskID, expID).
		Scan(&fp.VisibleAssetsCount, &fp.NonOriginCoveredAssetsCount); err != nil {
		return
	}

	if err = tx.QueryRowContext(ctx, `
SELECT
  COALESCE(SUM(CASE WHEN kind = 'goal' AND state IN ('met','concluded_none','exhausted','abandoned') THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN kind = 'intent' AND state = 'running' THEN 1 ELSE 0 END), 0),
  COALESCE(MAX(CASE WHEN kind = 'fact' AND state <> 'origin' AND state <> 'dismissed' THEN id ELSE 0 END), 0)
FROM exploration_nodes
WHERE exploration_id = $1`, expID).
		Scan(&fp.ConcludedGoalsCount, &runningIntents, &maxFactID); err != nil {
		return
	}
	return
}

func checkCausalOrExhaustedContinuationTx(ctx context.Context, tx *sql.Tx, expID, prevMaxFactID int64, addedIntentIDs []int64) (newCausalMaxID int64, ok bool, err error) {
	if len(addedIntentIDs) == 0 {
		return 0, false, nil
	}
	// Sub-case B1: newly created intent explicitly derived_from a newly committed
	// observed non-origin fact (id > prevMaxFactID).
	var causalFactMax int64
	if err := tx.QueryRowContext(ctx, `
SELECT COALESCE(MAX(f.id), 0)
  FROM exploration_edges e
  JOIN exploration_nodes f ON f.id = e.src_id AND f.exploration_id = e.exploration_id
 WHERE e.exploration_id = $1
   AND e.rel = 'derived_from'
   AND e.dst_id = ANY($2::bigint[])
   AND f.kind = 'fact'
   AND f.state <> 'origin' AND f.state <> 'dismissed'
   AND COALESCE(f.payload->>'confidence', 'observed') = 'observed'
   AND f.id > $3`, expID, addedIntentIDs, prevMaxFactID).Scan(&causalFactMax); err != nil {
		return 0, false, err
	}

	// Sub-case B2: newly created intent continues a budget-interrupted ('exhausted')
	// intent that yielded at least one new non-origin fact (id > prevMaxFactID),
	// linked via derived_from (on the fact or the exhausted intent) or targeting the
	// same anchored asset.
	var exhaustedFactMax int64
	if err := tx.QueryRowContext(ctx, `
SELECT COALESCE(MAX(f.id), 0)
  FROM exploration_nodes ie
  JOIN exploration_edges ey ON ey.exploration_id = ie.exploration_id
       AND ey.src_id = ie.id AND ey.rel = 'yields'
  JOIN exploration_nodes f ON f.id = ey.dst_id AND f.exploration_id = ie.exploration_id
 WHERE ie.exploration_id = $1
   AND ie.kind = 'intent' AND ie.state = 'exhausted'
   AND f.kind = 'fact' AND f.state <> 'origin' AND f.state <> 'dismissed'
   AND f.id > $3
   AND (
     EXISTS (
       SELECT 1 FROM exploration_edges ed
        WHERE ed.exploration_id = $1
          AND ed.rel = 'derived_from'
          AND ed.dst_id = ANY($2::bigint[])
          AND (ed.src_id = f.id OR ed.src_id = ie.id)
     )
     OR EXISTS (
       SELECT 1
         FROM exploration_anchors ea_old
         JOIN exploration_anchors ea_new ON ea_new.asset_id = ea_old.asset_id
        WHERE ea_old.node_id = ie.id
          AND ea_new.node_id = ANY($2::bigint[])
     )
   )`, expID, addedIntentIDs, prevMaxFactID).Scan(&exhaustedFactMax); err != nil {
		return 0, false, err
	}

	best := max(causalFactMax, exhaustedFactMax)
	if best > prevMaxFactID {
		return best, true, nil
	}
	return 0, false, nil
}

// FinishPlannerRound settles one completed (ReasonCompleted, err==nil) Planner
// round under the canonical tasks FOR UPDATE lock order using read-only SQL
// snapshot aggregation—never touching business write transactions.
func (d *DB) FinishPlannerRound(ctx context.Context, taskID, roundID int64, result PlannerRoundCommit) (PlannerProgress, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return PlannerProgress{}, err
	}
	defer tx.Rollback()

	var (
		expID        int64
		status       string
		paused       bool
		curRoundSeq  int64
		rawFP        []byte
		curNoProg    int
		pendingPause bool
	)
	err = tx.QueryRowContext(ctx, `
SELECT exploration_id, status, paused,
       COALESCE(planner_round_seq, 0),
       planner_progress_fp,
       COALESCE(no_progress_rounds, 0),
       COALESCE(pending_pause, false)
  FROM tasks
 WHERE id = $1 AND deleted_at IS NULL
 FOR UPDATE`, taskID).Scan(&expID, &status, &paused, &curRoundSeq, &rawFP, &curNoProg, &pendingPause)
	if errors.Is(err, sql.ErrNoRows) {
		return PlannerProgress{Outcome: PlannerOutcomeSkipped}, sql.ErrNoRows
	}
	if err != nil {
		return PlannerProgress{}, err
	}

	var prevFP PlannerProgressFingerprint
	hasBaseline := len(rawFP) > 0 && string(rawFP) != "null"
	if hasBaseline {
		_ = json.Unmarshal(rawFP, &prevFP)
	}

	// Never mutate a terminal task or a user-paused task.
	if IsTerminal(status) || (paused && !pendingPause) {
		return PlannerProgress{
			RoundSeq:         curRoundSeq,
			Outcome:          PlannerOutcomeSkipped,
			NoProgressRounds: curNoProg,
			ShouldWarn:       curNoProg >= PlannerStallWarnRounds,
			PendingPause:     pendingPause,
			Fingerprint:      prevFP,
		}, nil
	}
	// Idempotent guard if caller replays an already-settled roundID.
	if roundID > 0 && roundID <= curRoundSeq {
		return PlannerProgress{
			RoundSeq:         curRoundSeq,
			Outcome:          PlannerOutcomeSkipped,
			NoProgressRounds: curNoProg,
			ShouldWarn:       curNoProg >= PlannerStallWarnRounds,
			PendingPause:     pendingPause,
			Fingerprint:      prevFP,
		}, nil
	}

	nextRoundSeq := curRoundSeq + 1
	if roundID > nextRoundSeq {
		nextRoundSeq = roundID
	}

	var cleanAdded []int64
	seenAdded := map[int64]bool{}
	for _, id := range result.AddedIntentIDs {
		if id > 0 && !seenAdded[id] {
			seenAdded[id] = true
			cleanAdded = append(cleanAdded, id)
		}
	}

	curMacro, runningIntents, curMaxFactID, err := computePlannerMacroSnapshotTx(ctx, tx, taskID, expID)
	if err != nil {
		return PlannerProgress{}, err
	}

	var macroAdvanced bool
	if !hasBaseline {
		macroAdvanced = curMacro.FindingsCount > 0 ||
			curMacro.ConcludedGoalsCount > 0 ||
			curMacro.NonOriginCoveredAssetsCount > 0
	} else {
		macroAdvanced = curMacro.FindingsCount > prevFP.FindingsCount ||
			curMacro.VisibleAssetsCount > prevFP.VisibleAssetsCount ||
			curMacro.ConcludedGoalsCount > prevFP.ConcludedGoalsCount ||
			curMacro.NonOriginCoveredAssetsCount > prevFP.NonOriginCoveredAssetsCount
	}

	var (
		outcome    PlannerRoundOutcome
		nextNoProg int
		nextFP     PlannerProgressFingerprint
	)

	switch {
	case macroAdvanced:
		outcome = PlannerOutcomeAdvanced
		nextNoProg = 0
		nextFP = PlannerProgressFingerprint{
			FindingsCount:               max(curMacro.FindingsCount, prevFP.FindingsCount),
			VisibleAssetsCount:          max(curMacro.VisibleAssetsCount, prevFP.VisibleAssetsCount),
			ConcludedGoalsCount:         max(curMacro.ConcludedGoalsCount, prevFP.ConcludedGoalsCount),
			NonOriginCoveredAssetsCount: max(curMacro.NonOriginCoveredAssetsCount, prevFP.NonOriginCoveredAssetsCount),
			CausalChainProgressMaxID:    max(prevFP.CausalChainProgressMaxID, curMaxFactID),
			LastMaxFactID:               max(curMaxFactID, prevFP.LastMaxFactID),
			CausalHops:                  0,
		}

	case len(cleanAdded) == 0 && runningIntents > 0:
		// Exemption A: Planner emitted 0 new intents while waiting on in-flight running workers.
		outcome = PlannerOutcomeWaitingInflight
		nextNoProg = curNoProg
		nextFP = PlannerProgressFingerprint{
			FindingsCount:               max(curMacro.FindingsCount, prevFP.FindingsCount),
			VisibleAssetsCount:          max(curMacro.VisibleAssetsCount, prevFP.VisibleAssetsCount),
			ConcludedGoalsCount:         max(curMacro.ConcludedGoalsCount, prevFP.ConcludedGoalsCount),
			NonOriginCoveredAssetsCount: max(curMacro.NonOriginCoveredAssetsCount, prevFP.NonOriginCoveredAssetsCount),
			CausalChainProgressMaxID:    prevFP.CausalChainProgressMaxID,
			LastMaxFactID:               prevFP.LastMaxFactID,
			CausalHops:                  prevFP.CausalHops,
		}

	default:
		exempted := false
		if len(cleanAdded) > 0 && prevFP.CausalHops < MaxCausalDeepeningHops {
			causalMaxID, ok, cerr := checkCausalOrExhaustedContinuationTx(ctx, tx, expID, prevFP.LastMaxFactID, cleanAdded)
			if cerr != nil {
				return PlannerProgress{}, cerr
			}
			if ok && causalMaxID > prevFP.CausalChainProgressMaxID {
				exempted = true
				outcome = PlannerOutcomeExemptCausal
				nextNoProg = curNoProg
				nextFP = PlannerProgressFingerprint{
					FindingsCount:               max(curMacro.FindingsCount, prevFP.FindingsCount),
					VisibleAssetsCount:          max(curMacro.VisibleAssetsCount, prevFP.VisibleAssetsCount),
					ConcludedGoalsCount:         max(curMacro.ConcludedGoalsCount, prevFP.ConcludedGoalsCount),
					NonOriginCoveredAssetsCount: max(curMacro.NonOriginCoveredAssetsCount, prevFP.NonOriginCoveredAssetsCount),
					CausalChainProgressMaxID:    causalMaxID,
					LastMaxFactID:               max(curMaxFactID, causalMaxID),
					CausalHops:                  prevFP.CausalHops + 1,
				}
			}
		}
		if !exempted {
			outcome = PlannerOutcomeNoProgress
			nextNoProg = curNoProg + 1
			nextFP = PlannerProgressFingerprint{
				FindingsCount:               max(curMacro.FindingsCount, prevFP.FindingsCount),
				VisibleAssetsCount:          max(curMacro.VisibleAssetsCount, prevFP.VisibleAssetsCount),
				ConcludedGoalsCount:         max(curMacro.ConcludedGoalsCount, prevFP.ConcludedGoalsCount),
				NonOriginCoveredAssetsCount: max(curMacro.NonOriginCoveredAssetsCount, prevFP.NonOriginCoveredAssetsCount),
				CausalChainProgressMaxID:    prevFP.CausalChainProgressMaxID,
				LastMaxFactID:               max(curMaxFactID, prevFP.LastMaxFactID),
				CausalHops:                  prevFP.CausalHops,
			}
		}
	}

	nextPendingPause := pendingPause || nextNoProg >= PlannerStallPauseRounds
	encodedFP, err := json.Marshal(nextFP)
	if err != nil {
		return PlannerProgress{}, err
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE tasks
   SET planner_round_seq = $2,
       planner_progress_fp = $3::jsonb,
       no_progress_rounds = $4,
       pending_pause = $5
 WHERE id = $1`, taskID, nextRoundSeq, string(encodedFP), nextNoProg, nextPendingPause); err != nil {
		return PlannerProgress{}, err
	}
	if err := tx.Commit(); err != nil {
		return PlannerProgress{}, err
	}

	return PlannerProgress{
		RoundSeq:         nextRoundSeq,
		Outcome:          outcome,
		NoProgressRounds: nextNoProg,
		ShouldWarn:       nextNoProg >= PlannerStallWarnRounds,
		PendingPause:     nextPendingPause,
		Fingerprint:      nextFP,
	}, nil
}
