package db

import (
	"database/sql"
	"math"
	"testing"
	"time"
)

func TestNormalizeTaskSandboxMetricRejectsUnsafeLifecycleData(t *testing.T) {
	now := time.Now()
	valid := TaskSandboxMetricInput{TaskID: 1, CreatedAt: now, CollectedAt: now}
	if _, err := normalizeTaskSandboxMetric(valid); err != nil {
		t.Fatalf("valid metric: %v", err)
	}
	if _, err := normalizeTaskSandboxMetric(TaskSandboxMetricInput{TaskID: 1, CreatedAt: now, DestroyedAt: &now, DestructionCause: "task_scheduled_pause"}); err != nil {
		t.Fatalf("scheduled-pause metric: %v", err)
	}
	for _, input := range []TaskSandboxMetricInput{
		{TaskID: 0, CreatedAt: now},
		{TaskID: 1},
		{TaskID: 1, CreatedAt: now, CPUPercentPeak: math.NaN()},
		{TaskID: 1, CreatedAt: now, DestroyedAt: &now},
		{TaskID: 1, CreatedAt: now, DestroyedAt: &now, DestructionCause: "free-form"},
	} {
		if _, err := normalizeTaskSandboxMetric(input); err == nil {
			t.Fatalf("expected rejection for %#v", input)
		}
	}
}

func TestSandboxQueueStatsCountsOnlyQueuedIsolationTasks(t *testing.T) {
	sqlDB, err := sql.Open("pgx", testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	sqlDB.SetMaxOpenConns(1)
	if err := sqlDB.PingContext(t.Context()); err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	if _, err := sqlDB.Exec(`CREATE TEMP TABLE tasks (
		queued BOOLEAN, anti_honeypot_enabled BOOLEAN, queued_at TIMESTAMPTZ, deleted_at TIMESTAMPTZ
	)`); err != nil {
		t.Fatal(err)
	}
	d := &DB{sqlDB}
	check := func(wantCount int64, wantOldest time.Time) {
		t.Helper()
		count, oldest, err := d.SandboxQueueStats()
		if err != nil || count != wantCount || !oldest.Equal(wantOldest) {
			t.Fatalf("queue stats = (%d, %v, %v), want (%d, %v, nil)", count, oldest, err, wantCount, wantOldest)
		}
	}
	check(0, time.Time{})
	if _, err := sqlDB.Exec(`INSERT INTO tasks VALUES (TRUE, TRUE, NULL, NULL)`); err != nil {
		t.Fatal(err)
	}
	check(1, time.Time{})
	oldest := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := sqlDB.Exec(`INSERT INTO tasks VALUES
		(TRUE, TRUE, $1::timestamptz, NULL),
		(TRUE, TRUE, $1::timestamptz + INTERVAL '1 minute', NULL),
		(TRUE, FALSE, $1::timestamptz - INTERVAL '1 hour', NULL),
		(TRUE, NULL, $1::timestamptz - INTERVAL '1 hour', NULL),
		(FALSE, TRUE, $1::timestamptz - INTERVAL '1 hour', NULL),
		(TRUE, TRUE, $1::timestamptz - INTERVAL '1 hour', $1::timestamptz)`, oldest); err != nil {
		t.Fatal(err)
	}
	check(3, oldest)
}

func TestUpsertTaskSandboxMetricsNewLifecycleAndOutOfOrderSamples(t *testing.T) {
	sqlDB, err := sql.Open("pgx", testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	sqlDB.SetMaxOpenConns(1)
	if err := sqlDB.PingContext(t.Context()); err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	for _, statement := range []string{
		`CREATE TEMP TABLE tasks (id BIGINT PRIMARY KEY)`,
		`CREATE TEMP TABLE task_sandbox_metrics (
			task_id BIGINT PRIMARY KEY, sandbox_created_at TIMESTAMPTZ NOT NULL,
			creation_millis BIGINT NOT NULL, runtime_seconds BIGINT NOT NULL,
			cpu_percent_peak DOUBLE PRECISION NOT NULL, memory_bytes_peak BIGINT NOT NULL,
			destroyed_at TIMESTAMPTZ, destruction_cause TEXT NOT NULL,
			last_collected_at TIMESTAMPTZ NOT NULL)`,
		`INSERT INTO tasks (id) VALUES (1)`,
	} {
		if _, err := sqlDB.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	d := &DB{sqlDB}
	first := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	second := first.Add(24 * time.Hour)
	firstDestroyed := first.Add(90 * time.Second)
	secondDestroyed := second.Add(10 * time.Second)
	write := func(input TaskSandboxMetricInput) {
		t.Helper()
		if err := d.UpsertTaskSandboxMetrics([]TaskSandboxMetricInput{input}); err != nil {
			t.Fatal(err)
		}
	}
	write(TaskSandboxMetricInput{TaskID: 1, CreatedAt: first, CreationMillis: 500, RuntimeSeconds: 90, CPUPercentPeak: 80, MemoryBytesPeak: 1000, DestroyedAt: &firstDestroyed, DestructionCause: "task_closed", CollectedAt: firstDestroyed})
	write(TaskSandboxMetricInput{TaskID: 1, CreatedAt: second, CreationMillis: 300, RuntimeSeconds: 3, CPUPercentPeak: 2, MemoryBytesPeak: 20, CollectedAt: second})
	write(TaskSandboxMetricInput{TaskID: 1, CreatedAt: first, CreationMillis: 500, RuntimeSeconds: 999, CPUPercentPeak: 999, MemoryBytesPeak: 9999, DestroyedAt: &firstDestroyed, DestructionCause: "task_timeout", CollectedAt: second.Add(time.Hour)})

	var created time.Time
	var creation, runtime, memory int64
	var cpu float64
	var destroyed sql.NullTime
	var cause string
	read := func() {
		t.Helper()
		err := d.QueryRow(`SELECT sandbox_created_at, creation_millis, runtime_seconds, cpu_percent_peak, memory_bytes_peak, destroyed_at, destruction_cause FROM task_sandbox_metrics WHERE task_id=1`).Scan(&created, &creation, &runtime, &cpu, &memory, &destroyed, &cause)
		if err != nil {
			t.Fatal(err)
		}
	}
	read()
	if !created.Equal(second) || creation != 300 || runtime != 3 || cpu != 2 || memory != 20 || destroyed.Valid || cause != "" {
		t.Fatalf("old sample overwrote new lifecycle: created=%v creation=%d runtime=%d cpu=%v memory=%d destroyed=%v cause=%q", created, creation, runtime, cpu, memory, destroyed, cause)
	}
	write(TaskSandboxMetricInput{TaskID: 1, CreatedAt: second, CreationMillis: 300, RuntimeSeconds: 10, CPUPercentPeak: 9, MemoryBytesPeak: 30, DestroyedAt: &secondDestroyed, DestructionCause: "task_completed", CollectedAt: secondDestroyed})
	write(TaskSandboxMetricInput{TaskID: 1, CreatedAt: second, CreationMillis: 300, RuntimeSeconds: 2, CPUPercentPeak: 1, MemoryBytesPeak: 5, CollectedAt: second})
	read()
	if runtime != 10 || cpu != 9 || memory != 30 || !destroyed.Valid || !destroyed.Time.Equal(secondDestroyed) || cause != "task_completed" {
		t.Fatalf("stale sample overwrote terminal state: runtime=%d cpu=%v memory=%d destroyed=%v cause=%q", runtime, cpu, memory, destroyed, cause)
	}
}
