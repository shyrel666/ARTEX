package traffic

import (
	"log"
	"sync"
	"time"
)

// ftsPendingSchema holds index text committed atomically with its exchange row
// before the background FTS5 worker writes trigram entries into ex_fts.
// Any entry left behind by a crash or timeout is resumed on the next Open.
const ftsPendingSchema = `CREATE TABLE IF NOT EXISTS ex_fts_pending (
  rowid   INTEGER PRIMARY KEY,
  id      TEXT NOT NULL,
  content TEXT NOT NULL
);`

const (
	// ftsWaitLimit bounds how long a body search waits for queued indexing.
	ftsWaitLimit = 30 * time.Second
	// ftsCloseWaitLimit bounds how long Close waits to drain queued FTS jobs.
	// Any entry still remaining past this bound stays durable in ex_fts_pending
	// and is indexed automatically on the next Open.
	ftsCloseWaitLimit = 10 * time.Second
)

type ftsJob struct {
	rowid int64
	id    string
}

// ftsQueue writes trigram full-text entries on a single background goroutine so
// proxy responses are never blocked by synchronous FTS5 tokenization.
type ftsQueue struct {
	t           *Traffic
	mu          sync.Mutex
	cond        *sync.Cond
	jobs        []ftsJob
	queued      int64
	done        int64
	draining    bool
	closed      bool
	exited      chan struct{}
	beforeIndex func(ftsJob) // test-only hook invoked right before index(j)
}

func newFTSQueue(t *Traffic) *ftsQueue {
	q := &ftsQueue{t: t, exited: make(chan struct{})}
	q.cond = sync.NewCond(&q.mu)
	go q.run()
	return q
}

// resume queues entries left in ex_fts_pending by a prior run (e.g. crash or
// shutdown timeout).
func (q *ftsQueue) resume() {
	rows, err := q.t.db.Query(`SELECT rowid, id FROM ex_fts_pending ORDER BY rowid`)
	if err != nil {
		log.Printf("[traffic] 读取待补建全文索引队列失败：%v", err)
		return
	}
	var jobs []ftsJob
	for rows.Next() {
		var j ftsJob
		if err := rows.Scan(&j.rowid, &j.id); err != nil {
			log.Printf("[traffic] 扫描待补建全文索引项失败：%v", err)
			continue
		}
		jobs = append(jobs, j)
	}
	if err := rows.Err(); err != nil {
		log.Printf("[traffic] 遍历待补建全文索引队列失败：%v", err)
	}
	_ = rows.Close()
	if len(jobs) > 0 {
		log.Printf("[traffic] 补建上次未完成的全文索引：%d 条", len(jobs))
	}
	for _, j := range jobs {
		q.add(j)
	}
}

func (q *ftsQueue) add(j ftsJob) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.draining || q.closed {
		return // row stays durable in ex_fts_pending for the next Open
	}
	q.jobs = append(q.jobs, j)
	q.queued++
	q.cond.Broadcast()
}

// wait blocks until every job queued prior to the call has been indexed, the
// queue stops, or ftsWaitLimit expires.
func (q *ftsQueue) wait() {
	q.mu.Lock()
	defer q.mu.Unlock()
	target := q.queued
	if q.done >= target || q.closed {
		return
	}
	expired := false
	timer := time.AfterFunc(ftsWaitLimit, func() {
		q.mu.Lock()
		expired = true
		q.cond.Broadcast()
		q.mu.Unlock()
	})
	defer timer.Stop()
	for q.done < target && !q.closed && !expired {
		q.cond.Wait()
	}
	if expired && q.done < target {
		log.Printf("[traffic] 全文索引追赶超时，按当前已建索引执行搜索（剩余 %d 条）", target-q.done)
	}
}

// closeAndDrain stops admitting new jobs and waits up to limit for already
// queued jobs to flush into ex_fts before stopping the worker.
func (q *ftsQueue) closeAndDrain(limit time.Duration) {
	q.mu.Lock()
	q.draining = true
	if limit <= 0 {
		q.closed = true
	}
	q.cond.Broadcast()
	var timer *time.Timer
	if limit > 0 && !q.closed {
		timer = time.AfterFunc(limit, func() {
			q.mu.Lock()
			if !q.closed {
				q.closed = true
				q.cond.Broadcast()
			}
			q.mu.Unlock()
		})
	}
	q.mu.Unlock()

	<-q.exited
	if timer != nil {
		timer.Stop()
	}
}

func (q *ftsQueue) run() {
	defer close(q.exited)
	for {
		q.mu.Lock()
		for len(q.jobs) == 0 && !q.draining && !q.closed {
			q.cond.Wait()
		}
		if q.closed || (q.draining && len(q.jobs) == 0) {
			q.closed = true
			q.cond.Broadcast()
			q.mu.Unlock()
			return
		}
		j := q.jobs[0]
		q.jobs = q.jobs[1:]
		hook := q.beforeIndex
		q.mu.Unlock()

		if hook != nil {
			hook(j)
		}
		q.index(j)

		q.mu.Lock()
		q.done++
		q.cond.Broadcast()
		q.mu.Unlock()
	}
}

// index moves one pending entry into ex_fts. Joining against exchanges ensures
// an exchange deleted or replaced after queueing is skipped and its pending row
// removed cleanly.
func (q *ftsQueue) index(j ftsJob) {
	q.t.wmu.Lock()
	defer q.t.wmu.Unlock()
	tx, err := q.t.db.Begin()
	if err != nil {
		log.Printf("[traffic] 异步写全文索引失败（exchange=%s，开启事务）：%v", j.id, err)
		return
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content)
SELECT p.rowid, p.content FROM ex_fts_pending p
JOIN exchanges e ON e.rowid=p.rowid AND e.id=p.id
WHERE p.rowid=? AND p.id=?`, j.rowid, j.id); err != nil {
		log.Printf("[traffic] 异步写全文索引失败（exchange=%s）：%v", j.id, err)
		return
	}
	if _, err := tx.Exec(`DELETE FROM ex_fts_pending WHERE rowid=? AND id=?`, j.rowid, j.id); err != nil {
		log.Printf("[traffic] 清理待索引记录失败（exchange=%s）：%v", j.id, err)
		return
	}
	if err := tx.Commit(); err != nil {
		log.Printf("[traffic] 提交全文索引失败（exchange=%s）：%v", j.id, err)
	}
}
