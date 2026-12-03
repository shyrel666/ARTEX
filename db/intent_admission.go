package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// DiscardOpenIntent compensates a follow-up creation when task admission fails.
// Lock and validate the intent row before deleting activity rows so the lock
// order matches CancelIntent (exploration_nodes before activity) and cannot
// deadlock. If a concurrent hard delete already removed the intent, treat the
// compensation as complete.
func (s *ExplorationStore) DiscardOpenIntent(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := s.lockIntentCleanupTask(context.Background(), tx); err != nil {
		return err
	}
	if err := s.lockExplorationForGraphWrite(context.Background(), tx); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return tx.Commit()
		}
		return err
	}
	var state string
	err = tx.QueryRow(`SELECT state FROM exploration_nodes
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, id, s.expID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return tx.Commit()
	}
	if err != nil {
		return err
	}
	if state != "open" {
		return fmt.Errorf("open intent %d was not available for admission rollback (state=%s)", id, state)
	}
	if _, err := tx.Exec(`DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2`, s.expID, id); err != nil {
		return err
	}
	res, err := tx.Exec(`DELETE FROM exploration_nodes
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='open'`, id, s.expID)
	if err != nil {
		return err
	}
	removed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if removed != 1 {
		return fmt.Errorf("open intent %d was not available for admission rollback", id)
	}
	return tx.Commit()
}
