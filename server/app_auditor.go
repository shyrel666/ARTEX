package server

import (
	"database/sql"
	"errors"

	"github.com/Autumn-27/artex/agent"
)

const (
	appAuditorAgentKey  = "app_auditor"
	appAuditorAgentName = "APP 静态审计"
	appAuditorAgentDesc = "针对 Android APK/AAB/XAPK、iOS IPA 与 HarmonyOS HAP 执行四阶段静态反编译、OWASP MASVS 8 域闭环审计与机械防幻觉终审。"
	appAuditorSkillName = "app-static-audit"
	appAuditorSeedFlag  = "app_auditor_seed_v1"
)

var appAuditorDefaultTools = []string{
	"insert_assets",
	"list_assets",
	"list_companies",
	"add_task_hint",
}

// seedAppAuditor seeds the editable app_auditor conversation agent once in an
// atomic transaction guarded by an advisory lock and settings flag.
// Once seeded, user edits or deletion survive restarts; a pre-existing
// app_auditor record is kept untouched while recording the one-shot seed flag.
func (s *Server) seedAppAuditor() error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Lock this one-shot migration across concurrent server initializations.
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741011)`); err != nil {
		return err
	}

	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, appAuditorSeedFlag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		return nil
	}

	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled,run_seconds,interactive_shell)
	VALUES ($1,$2,$3,'assistant',false,true,0,false)
	ON CONFLICT (key) DO NOTHING RETURNING id`,
		appAuditorAgentKey, appAuditorAgentName, appAuditorAgentDesc).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'内置默认','system') RETURNING id`, id, agent.AppAuditorDefaultPrompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
		if _, err = tx.Exec(`INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled)
		VALUES ($1,$2,true) ON CONFLICT (agent_id,skill_name) DO NOTHING`, id, appAuditorSkillName); err != nil {
			return err
		}
		for _, toolKey := range appAuditorDefaultTools {
			if _, err = tx.Exec(`UPDATE tools
			SET agents = CASE
				WHEN jsonb_typeof(agents) = 'array' THEN agents || to_jsonb($1::text)
				ELSE jsonb_build_array($1::text)
			END
			WHERE key=$2
			  AND NOT (CASE WHEN jsonb_typeof(agents) = 'array' THEN agents ELSE '[]'::jsonb END ? $1)`,
				appAuditorAgentKey, toolKey); err != nil {
				return err
			}
		}
	}

	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true')
	ON CONFLICT(key) DO UPDATE SET value='true'`, appAuditorSeedFlag); err != nil {
		return err
	}
	return tx.Commit()
}
