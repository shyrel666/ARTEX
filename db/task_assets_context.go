package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// coveredExplorationNodePredicate defines when an anchored exploration node
// counts an asset as empirically covered across TaskAssetOverview,
// InspectVisibleAssetCoverage, and FinishPlannerRound macro snapshots:
// either a non-origin, non-dismissed observed fact (defaulting omitted
// confidence to 'observed') or a confirmed finding.
const coveredExplorationNodePredicate = `(
  (en.kind = 'fact' AND en.state <> 'origin' AND en.state <> 'dismissed'
   AND COALESCE(NULLIF(BTRIM(en.payload->>'confidence'), ''), 'observed') = 'observed')
  OR (en.kind = 'finding' AND en.state = 'confirmed')
)`

// directTaskContextCTE is the current task plus exactly its explicitly related
// source tasks. It is deliberately non-recursive.
const directTaskContextCTE = `
context_tasks AS (
  SELECT t.id AS task_id, t.exploration_id
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id, source.exploration_id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=$1
)`

const contextCoverageCTE = directTaskContextCTE + `,
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON (` + taskScopeAssetMatchPredicate + `
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
	UNION
	SELECT a.id, a.type,
	       COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
	FROM assets a
	JOIN exploration_anchors ea ON ea.asset_id=a.id
	JOIN exploration_nodes en ON en.id=ea.node_id
	JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id AND ` + coveredExplorationNodePredicate + `
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
)`

// taskAssetTargetCTE defines the task-scoped visible asset inventory:
//   - Non-strict mode: assets explicitly linked to the live task ($1 = ANY(task_ids))
//     UNION assets matched by declared task_scope of the live task or its live direct
//     source tasks (preventing AddAutoScope 0->1 flips from dropping seeded/app assets
//     while preserving add_task_scope expansion and source-task inheritance).
//   - Strict mode: when >= 1 manual effective task_scope row exists, strictly
//     assets matched by the live task's own manual effective task_scope rules
//     (ignoring legacy auto/agent scope rows); when 0 manual effective rows
//     exist, preserves fallback to existing effective task_scope rows or
//     $1 = ANY(task_ids) initial seeds when 0 effective scope rows exist.
const taskAssetTargetCTE = `
live_task AS (
  SELECT t.id AS task_id, t.exploration_id,
         COALESCE(t.strict_scope, false) AS strict_scope,
         COALESCE(t.coverage_enabled, true) AS coverage_enabled
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
),
context_tasks AS (
  SELECT lt.task_id, lt.exploration_id
  FROM live_task lt
  UNION ALL
  SELECT source.id, source.exploration_id
  FROM live_task lt
  JOIN task_relations relation ON relation.task_id=lt.task_id
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
),
raw_strict_scope AS (
  SELECT ts.*
  FROM task_scope ts
  JOIN live_task lt ON lt.task_id=ts.task_id AND lt.strict_scope
  WHERE ts.kind IN ('company', 'root_domain', 'subdomain', 'ip', 'cidr', 'icp')
),
effective_strict_scope AS (
  SELECT rs.*
  FROM raw_strict_scope rs
  WHERE rs.source = 'manual'
     OR NOT EXISTS (SELECT 1 FROM raw_strict_scope m WHERE m.source = 'manual')
),
target AS (
  SELECT a.id
  FROM assets a
  JOIN live_task lt ON NOT lt.strict_scope
  WHERE lt.task_id=ANY(a.task_ids)
  UNION
  SELECT a.id
  FROM assets a
  JOIN live_task lt ON NOT lt.strict_scope
  JOIN task_scope ts ON (` + taskScopeAssetMatchPredicate + `
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  UNION
  SELECT a.id
  FROM assets a
  JOIN live_task lt ON lt.strict_scope
  WHERE EXISTS (SELECT 1 FROM effective_strict_scope)
    AND EXISTS (SELECT 1 FROM effective_strict_scope ts WHERE (` + taskScopeAssetMatchPredicate + `))
  UNION
  SELECT a.id
  FROM assets a
  JOIN live_task lt ON lt.strict_scope
  WHERE NOT EXISTS (SELECT 1 FROM effective_strict_scope)
    AND lt.task_id=ANY(a.task_ids)
)`

// ListTaskScopeWithSources returns the current task's scope followed by the
// scopes of its direct source tasks. TaskScope.TaskID preserves provenance.
func (s *AssetStore) ListTaskScopeWithSources(taskID int64) ([]TaskScope, error) {
	rows, err := s.db.Query(`WITH `+directTaskContextCTE+`
SELECT ts.id, ts.task_id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')
FROM task_scope ts
JOIN context_tasks ctx ON ctx.task_id=ts.task_id
LEFT JOIN companies c ON c.id=ts.company_id
ORDER BY CASE WHEN ts.task_id=$1 THEN 0 ELSE 1 END, ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var scope TaskScope
		var companyID int64
		if err := rows.Scan(&scope.ID, &scope.TaskID, &scope.Kind, &companyID, &scope.CompanyName, &scope.Domain, &scope.Net, &scope.Value, &scope.Source, &scope.Reason); err != nil {
			return nil, err
		}
		if companyID > 0 {
			scope.CompanyID = &companyID
		}
		out = append(out, scope)
	}
	return out, rows.Err()
}

// TaskCoverageWithSources computes one coverage view over the union of the
// current task and its direct sources: source scopes and anchored assets extend
// the denominator, while fact anchors count as tested. No row is copied.
func (s *AssetStore) TaskCoverageWithSources(taskID int64) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	_ = s.db.QueryRow(`WITH `+directTaskContextCTE+`
SELECT count(*) FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id`, taskID).Scan(&cov.ScopeRows)
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT target.type, count(*) AS total,
       count(*) FILTER (WHERE target.id IN (SELECT asset_id FROM tested)) AS tested
FROM target GROUP BY target.type ORDER BY target.type`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var byType CoverageByType
		if err := rows.Scan(&byType.Type, &byType.Total, &byType.Tested); err != nil {
			return nil, err
		}
		cov.ByType = append(cov.ByType, byType)
		cov.Denominator += byType.Total
		cov.Tested += byType.Tested
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cov.Denominator > 0 {
		pct := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &pct
	}
	return cov, nil
}

// ListUntestedAssetsWithSources is the direct-source-aware backlog query used
// by inherited tasks. Source fact anchors remove assets from the backlog.
func (s *AssetStore) ListUntestedAssetsWithSources(taskID int64, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	args := []any{taskID}
	if typ != "" {
		typeFilter = " AND target.type = $2"
		args = append(args, typ)
	}
	var total int
	if err := s.db.QueryRow(`WITH `+contextCoverageCTE+`
SELECT count(*) FROM target WHERE target.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	limitPosition := strconv.Itoa(len(args) + 1)
	offsetPosition := strconv.Itoa(len(args) + 2)
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY target.id LIMIT $`+limitPosition+` OFFSET $`+offsetPosition, pageArgs...)
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		var asset CoverageAsset
		if err := rows.Scan(&asset.ID, &asset.Type, &asset.Label); err != nil {
			return nil, total, err
		}
		out = append(out, asset)
	}
	return out, total, rows.Err()
}

// HostsByTaskWithSources resolves exact HTTP host candidates from assets that
// are attached to, anchored by, or in scope for the current task or a direct
// source. Traffic remains global and is not copied. This read helper must not be
// used for destructive task cleanup; HostsByTask intentionally retains that
// narrower, task-owned behavior.
func (s *AssetStore) HostsByTaskWithSources(taskID int64) ([]string, error) {
	rows, err := s.db.Query(`WITH `+directTaskContextCTE+`,
context_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  WHERE EXISTS (SELECT 1 FROM context_tasks ctx WHERE ctx.task_id=ANY(a.task_ids))
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
  UNION
  SELECT DISTINCT a.id
  FROM assets a
  JOIN task_scope ts ON (` + taskScopeAssetMatchPredicate + `
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
)
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'')
FROM assets a JOIN context_assets ctx ON ctx.id=a.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := map[string]struct{}{}
	add := func(host string) {
		host = strings.TrimSpace(strings.ToLower(host))
		if host != "" {
			hosts[host] = struct{}{}
		}
	}
	for rows.Next() {
		var domain, ip, rawURL string
		if err := rows.Scan(&domain, &ip, &rawURL); err != nil {
			return nil, err
		}
		add(domain)
		add(ip)
		if parsed, err := url.Parse(rawURL); err == nil {
			add(parsed.Hostname())
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(hosts))
	for host := range hosts {
		out = append(out, host)
	}
	sort.Strings(out)
	return out, nil
}

const visibleAssetCoverageCTE = taskAssetTargetCTE + `,
covered AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
       AND ` + coveredExplorationNodePredicate + `
  JOIN context_tasks ctx ON ctx.exploration_id = en.exploration_id
  WHERE ea.asset_id IN (SELECT id FROM target)
)`

// TaskAssetOverview computes a snapshot-consistent asset inventory summary for
// graph_overview and Planner wake-up pre-fetch:
//   - 0 visible assets: Total=0
//   - 1..inlineLimit visible assets: Total, ByType, Inline=true, and Items ordered by ID ASC
//   - >inlineLimit visible assets: Total, ByType, Inline=false (no inline items)
//
// When coverage is enabled, CoveredVisible + UncoveredVisible == Total.
// Disabled coverage leaves inline items at "unknown".
func (s *AssetStore) TaskAssetOverview(ctx context.Context, taskID int64, inlineLimit int) (TaskAssetOverview, error) {
	if taskID <= 0 {
		return TaskAssetOverview{}, fmt.Errorf("资产摘要需要有效的任务 ID")
	}
	if ctx == nil {
		ctx = s.opCtx()
	}
	if inlineLimit <= 0 {
		inlineLimit = DefaultAssetOverviewInlineLimit
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return TaskAssetOverview{}, err
	}
	defer tx.Rollback()

	typeRows, err := tx.QueryContext(ctx, "WITH "+taskAssetTargetCTE+
		" SELECT a.type, COUNT(*) FROM assets a WHERE a.id IN (SELECT id FROM target) GROUP BY a.type", taskID)
	if err != nil {
		return TaskAssetOverview{}, err
	}
	counts, err := scanTypeCounts(typeRows)
	typeRows.Close()
	if err != nil {
		return TaskAssetOverview{}, err
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	ov := TaskAssetOverview{Total: total, ByType: counts}
	if total == 0 || total > inlineLimit {
		// Keep the count on the inventory snapshot, without loading individual assets.
		err := tx.QueryRowContext(ctx, `WITH `+visibleAssetCoverageCTE+`
SELECT coverage_enabled,
       CASE WHEN coverage_enabled AND $2::bigint > 0 THEN (SELECT COUNT(*) FROM covered) ELSE 0 END
FROM live_task`, taskID, total).Scan(&ov.CoverageEnabled, &ov.CoveredVisible)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return TaskAssetOverview{}, err
		}
		if ov.CoverageEnabled {
			ov.UncoveredVisible = total - ov.CoveredVisible
		}
		return ov, tx.Commit()
	}

	itemRows, err := tx.QueryContext(ctx, "WITH "+taskAssetTargetCTE+`
SELECT a.id, a.type,
       COALESCE(a.method, ''),
       COALESCE(a.url, ''),
       COALESCE(a.domain, ''),
       COALESCE(a.ip, ''),
       COALESCE(a.port, 0),
       COALESCE(a.service_name, ''),
       COALESCE(a.app_name, ''),
       COALESCE(a.root_domain, ''),
       lt.coverage_enabled
FROM assets a
CROSS JOIN live_task lt
WHERE a.id IN (SELECT id FROM target)
ORDER BY a.id ASC`, taskID)
	if err != nil {
		return TaskAssetOverview{}, err
	}
	items := make([]TaskAssetOverviewItem, 0, total)
	ids := make([]int64, 0, total)
	for itemRows.Next() {
		var (
			id                              int64
			typ, method, rawURL, domain, ip string
			port                            int
			serviceName, appName, rootDom   string
		)
		if err := itemRows.Scan(&id, &typ, &method, &rawURL, &domain, &ip, &port, &serviceName, &appName, &rootDom, &ov.CoverageEnabled); err != nil {
			itemRows.Close()
			return TaskAssetOverview{}, err
		}
		label := formatAssetOverviewLabel(typ, method, rawURL, domain, ip, port, serviceName, appName, rootDom)
		items = append(items, TaskAssetOverviewItem{
			ID:       id,
			Type:     typ,
			Label:    label,
			Coverage: AssetCoverageUnknown,
		})
		ids = append(ids, id)
	}
	if err := itemRows.Err(); err != nil {
		itemRows.Close()
		return TaskAssetOverview{}, err
	}
	itemRows.Close()

	if ov.CoverageEnabled {
		coveredSet := make(map[int64]bool, len(ids))
		covRows, err := tx.QueryContext(ctx, "WITH "+directTaskContextCTE+`
SELECT DISTINCT ea.asset_id
FROM exploration_anchors ea
JOIN exploration_nodes en ON en.id=ea.node_id AND `+coveredExplorationNodePredicate+`
JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
WHERE ea.asset_id=ANY($2::bigint[])`, taskID, ids)
		if err != nil {
			return TaskAssetOverview{}, err
		}
		defer covRows.Close()
		for covRows.Next() {
			var aid int64
			if err := covRows.Scan(&aid); err != nil {
				return TaskAssetOverview{}, err
			}
			coveredSet[aid] = true
		}
		if err := covRows.Err(); err != nil {
			return TaskAssetOverview{}, err
		}
		for i := range items {
			if coveredSet[items[i].ID] {
				items[i].Coverage = AssetCoverageCovered
				ov.CoveredVisible++
			} else {
				items[i].Coverage = AssetCoverageUncovered
				ov.UncoveredVisible++
			}
		}
	}

	ov.Inline = true
	ov.Items = items
	return ov, tx.Commit()
}

func formatAssetOverviewLabel(typ, method, rawURL, domain, ip string, port int, serviceName, appName, rootDom string) string {
	var raw string
	switch typ {
	case "endpoint":
		m := strings.ToUpper(strings.TrimSpace(method))
		u := strings.TrimSpace(rawURL)
		if m != "" && u != "" {
			raw = m + " " + u
		} else if u != "" {
			raw = u
		}
	case "service":
		if u := strings.TrimSpace(rawURL); u != "" {
			raw = u
		} else {
			host := strings.TrimSpace(domain)
			if host == "" {
				host = strings.TrimSpace(ip)
			}
			svc := strings.TrimSpace(serviceName)
			switch {
			case host != "" && port > 0 && svc != "":
				raw = fmt.Sprintf("%s:%d/%s", host, port, svc)
			case host != "" && port > 0:
				raw = fmt.Sprintf("%s:%d", host, port)
			case host != "":
				raw = host
			}
		}
	case "app":
		raw = strings.TrimSpace(appName)
	case "ip":
		raw = strings.TrimSpace(ip)
	case "subdomain", "root_domain":
		raw = strings.TrimSpace(domain)
	}
	if raw == "" {
		for _, cand := range []string{rawURL, domain, ip, appName, rootDom} {
			if s := strings.TrimSpace(cand); s != "" {
				raw = s
				break
			}
		}
	}
	return truncateSingleLineRunes(raw, MaxAssetOverviewLabelRunes)
}

func truncateSingleLineRunes(s string, maxRunes int) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.TrimSpace(s)
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	if maxRunes == 1 {
		return "…"
	}
	return string(runes[:maxRunes-1]) + "…"
}

// ScopedAssetCoverageItem holds one visible asset's coverage status and matching
// identifiers used by conclude_goal's target-scope verification gate.
type ScopedAssetCoverageItem struct {
	ID          int64
	Type        string
	Label       string
	Covered     bool
	MatchTokens []string
}

// VisibleAssetCoverageSnapshot summarizes non-origin fact coverage across all
// visible assets of taskID in a single RepeatableRead read-only snapshot.
type VisibleAssetCoverageSnapshot struct {
	CoverageEnabled  bool
	TotalVisible     int
	CoveredVisible   int
	UncoveredVisible int
	ScopedAssets     []ScopedAssetCoverageItem
	AllScopedVisible bool
	AllScopedCovered bool
}

// InspectVisibleAssetCoverage evaluates how many visible assets of taskID remain
// uncovered (excluding state='origin' root anchors) and optionally checks whether
// every asset in scopeAssetIDs is visible and covered.
func (s *AssetStore) InspectVisibleAssetCoverage(ctx context.Context, taskID int64, scopeAssetIDs []int64) (VisibleAssetCoverageSnapshot, error) {
	if taskID <= 0 {
		return VisibleAssetCoverageSnapshot{}, fmt.Errorf("覆盖度检查需要有效的任务 ID")
	}
	if ctx == nil {
		ctx = s.opCtx()
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return VisibleAssetCoverageSnapshot{}, err
	}
	defer tx.Rollback()

	var covEnabled bool
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(coverage_enabled, true) FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&covEnabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return VisibleAssetCoverageSnapshot{}, tx.Commit()
		}
		return VisibleAssetCoverageSnapshot{}, err
	}
	if !covEnabled {
		return VisibleAssetCoverageSnapshot{CoverageEnabled: false}, tx.Commit()
	}

	var totalVis, coveredVis int
	if err := tx.QueryRowContext(ctx, `WITH `+visibleAssetCoverageCTE+`
SELECT (SELECT COUNT(*) FROM target), (SELECT COUNT(*) FROM covered)`, taskID).Scan(&totalVis, &coveredVis); err != nil {
		return VisibleAssetCoverageSnapshot{}, err
	}

	snap := VisibleAssetCoverageSnapshot{
		CoverageEnabled:  true,
		TotalVisible:     totalVis,
		CoveredVisible:   coveredVis,
		UncoveredVisible: max(totalVis-coveredVis, 0),
	}

	var cleanIDs []int64
	seen := map[int64]bool{}
	for _, id := range scopeAssetIDs {
		if id > 0 && !seen[id] {
			seen[id] = true
			cleanIDs = append(cleanIDs, id)
		}
	}
	if len(cleanIDs) > 0 {
		rows, err := tx.QueryContext(ctx, `WITH `+taskAssetTargetCTE+`,
covered AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
       AND `+coveredExplorationNodePredicate+`
  JOIN context_tasks ctx ON ctx.exploration_id = en.exploration_id
  WHERE ea.asset_id = ANY($2::bigint[])
)
SELECT a.id, a.type,
       COALESCE(a.method, ''), COALESCE(a.url, ''), COALESCE(a.domain, ''),
       COALESCE(a.ip, ''), COALESCE(a.port, 0), COALESCE(a.service_name, ''),
       COALESCE(a.app_name, ''), COALESCE(a.root_domain, ''),
       EXISTS(SELECT 1 FROM covered c WHERE c.asset_id = a.id)
FROM assets a
WHERE a.id = ANY($2::bigint[]) AND a.id IN (SELECT id FROM target)
ORDER BY a.id ASC`, taskID, cleanIDs)
		if err != nil {
			return VisibleAssetCoverageSnapshot{}, err
		}
		allCov := true
		for rows.Next() {
			var (
				id                              int64
				typ, method, rawURL, domain, ip string
				port                            int
				serviceName, appName, rootDom   string
				isCov                           bool
			)
			if err := rows.Scan(&id, &typ, &method, &rawURL, &domain, &ip, &port, &serviceName, &appName, &rootDom, &isCov); err != nil {
				rows.Close()
				return VisibleAssetCoverageSnapshot{}, err
			}
			if !isCov {
				allCov = false
			}
			var tokens []string
			addTok := func(v string) {
				v = strings.ToLower(strings.TrimSpace(v))
				if len(v) >= 2 {
					tokens = append(tokens, v)
				}
			}
			addTok(rawURL)
			addTok(domain)
			addTok(ip)
			addTok(appName)
			if rawURL != "" {
				if parsed, perr := url.Parse(rawURL); perr == nil {
					addTok(parsed.Host)
					addTok(parsed.Hostname())
					if p := strings.TrimSpace(parsed.Path); p != "" && p != "/" {
						addTok(p)
					}
				}
			}
			snap.ScopedAssets = append(snap.ScopedAssets, ScopedAssetCoverageItem{
				ID:          id,
				Type:        typ,
				Label:       formatAssetOverviewLabel(typ, method, rawURL, domain, ip, port, serviceName, appName, rootDom),
				Covered:     isCov,
				MatchTokens: tokens,
			})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return VisibleAssetCoverageSnapshot{}, err
		}
		rows.Close()
		snap.AllScopedVisible = len(snap.ScopedAssets) == len(cleanIDs)
		snap.AllScopedCovered = snap.AllScopedVisible && allCov
	}

	if err := tx.Commit(); err != nil {
		return VisibleAssetCoverageSnapshot{}, err
	}
	return snap, nil
}
