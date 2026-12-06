package store

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// Berth shares its PostgreSQL server with the apps it manages; it must not hold many connections.
func TestPoolIsCapped(t *testing.T) {
	dsn := os.Getenv("BERTH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("BERTH_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := Open(ctx, dsn+"&search_path=store_test")
	if err != nil {
		// the schema may not exist yet; create it through a plain connection first
		raw, e := Open(ctx, dsn)
		if e != nil {
			t.Fatal(e)
		}
		raw.Pool.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS store_test`)
		raw.Pool.Close()
		if st, err = Open(ctx, dsn+"&search_path=store_test"); err != nil {
			t.Fatal(err)
		}
	}
	defer st.Pool.Close()
	if got := st.Pool.Config().MaxConns; got != maxPoolConns || got > 5 {
		t.Fatalf("pool max is %d, want %d", got, maxPoolConns)
	}
	// 40 concurrent queries must never open more than the cap
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st.Pool.Exec(ctx, `SELECT pg_sleep(0.05)`)
		}()
	}
	time.Sleep(60 * time.Millisecond)
	if n := st.Pool.Stat().TotalConns(); n > maxPoolConns {
		t.Fatalf("pool opened %d connections, cap is %d", n, maxPoolConns)
	}
	wg.Wait()
}

func TestSSHLoginNotifiedKeys(t *testing.T) {
	dsn := os.Getenv("BERTH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("BERTH_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	raw, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	raw.Pool.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS store_test_ssh`)
	raw.Pool.Close()
	st, err := Open(ctx, dsn+"&search_path=store_test_ssh")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Pool.Close()
	st.Pool.Exec(ctx, `DELETE FROM ssh_login_notified`)

	if first, err := st.MarkSSHLogin(ctx, "~baseline"); err != nil || !first {
		t.Fatalf("first mark: %v %v", first, err)
	}
	if again, err := st.MarkSSHLogin(ctx, "~baseline"); err != nil || again {
		t.Fatalf("the same key twice must report it was already there: %v %v", again, err)
	}
	st.MarkSSHLogin(ctx, "1|ubuntu|1.2.3.4|22")
	got, err := st.SSHLoginsNotified(ctx, []string{"1|ubuntu|1.2.3.4|22", "2|ubuntu|1.2.3.4|22"})
	if err != nil || !got["1|ubuntu|1.2.3.4|22"] || got["2|ubuntu|1.2.3.4|22"] || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := st.SSHLoginsNotified(ctx, nil); err != nil || len(got) != 0 {
		t.Fatalf("no keys: %v %v", got, err)
	}
	// pruning forgets old logins but never the baseline marker
	st.Pool.Exec(ctx, `UPDATE ssh_login_notified SET at = now() - interval '90 days'`)
	if err := st.PruneSSHLogins(ctx, time.Now().Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, _ = st.SSHLoginsNotified(ctx, []string{"~baseline", "1|ubuntu|1.2.3.4|22"})
	if !got["~baseline"] || got["1|ubuntu|1.2.3.4|22"] {
		t.Fatalf("after pruning: %v", got)
	}
}

func TestHostEvents(t *testing.T) {
	dsn := os.Getenv("BERTH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("BERTH_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	raw, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	raw.Pool.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS store_test_host`)
	raw.Pool.Close()
	st, err := Open(ctx, dsn+"&search_path=store_test_host")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Pool.Close()
	st.Pool.Exec(ctx, `DELETE FROM host_events`)

	now := time.Now()
	alert := HostEvent{Key: "a1", At: now, Kind: "new_user", Severity: "alert", Summary: "User account created: x", Detail: "d"}
	got, isNew, err := st.RecordHostEvent(ctx, alert, false)
	if err != nil || !isNew || got.ID == 0 || got.EmailedAt != nil {
		t.Fatalf("new alert: %+v %v %v", got, isNew, err)
	}
	if _, again, err := st.RecordHostEvent(ctx, alert, false); err != nil || again {
		t.Fatalf("the same key must not be new twice: %v %v", again, err)
	}
	// silent rows count as sent: they are history
	if s, _, _ := st.RecordHostEvent(ctx, HostEvent{Key: "a2", At: now, Kind: "new_user", Severity: "alert", Summary: "old"}, true); s.EmailedAt == nil || s.DigestedAt == nil {
		t.Fatalf("silent: %+v", s)
	}
	st.RecordHostEvent(ctx, HostEvent{Key: "d1", At: now, Kind: "sudo_cmd", Severity: "digest", Summary: "ran"}, false)
	st.RecordHostEvent(ctx, HostEvent{Key: "~baseline|auth", At: now.Add(-90 * 24 * time.Hour), Kind: "marker", Severity: "marker", Summary: "m"}, true)

	pending, err := st.PendingHostAlerts(ctx, now.Add(-time.Hour))
	if err != nil || len(pending) != 1 || pending[0].Key != "a1" {
		t.Fatalf("pending alerts: %+v %v", pending, err)
	}
	if old, _ := st.PendingHostAlerts(ctx, now.Add(time.Hour)); len(old) != 0 {
		t.Fatalf("alerts older than the window are not retried: %+v", old)
	}
	if err := st.MarkHostEmailed(ctx, got.ID); err != nil {
		t.Fatal(err)
	}
	if p, _ := st.PendingHostAlerts(ctx, now.Add(-time.Hour)); len(p) != 0 {
		t.Fatalf("after sending: %+v", p)
	}

	dg, err := st.PendingHostDigest(ctx)
	if err != nil || len(dg) != 1 || dg[0].Key != "d1" {
		t.Fatalf("digest: %+v %v", dg, err)
	}
	if err := st.MarkHostDigested(ctx, []int64{dg[0].ID}); err != nil {
		t.Fatal(err)
	}
	if dg, _ := st.PendingHostDigest(ctx); len(dg) != 0 {
		t.Fatalf("after digest: %+v", dg)
	}

	recent, err := st.RecentHostEvents(ctx, 10)
	if err != nil || len(recent) != 2 || recent[0].Key == "a2" || recent[1].Key == "a2" {
		t.Fatalf("recent must not list bookkeeping rows or the silent first-run ones: %+v %v", recent, err)
	}

	// pruning forgets old events, but not ports, first sudo of a user or baselines
	st.RecordHostEvent(ctx, HostEvent{Key: "p1", At: now.Add(-90 * 24 * time.Hour), Kind: "port", Severity: "alert", Summary: "p"}, true)
	st.RecordHostEvent(ctx, HostEvent{Key: "su1", At: now.Add(-90 * 24 * time.Hour), Kind: "sudo_user", Severity: "alert", Summary: "s"}, true)
	st.RecordHostEvent(ctx, HostEvent{Key: "old", At: now.Add(-90 * 24 * time.Hour), Kind: "sudo_cmd", Severity: "digest", Summary: "o"}, true)
	if err := st.PruneHostEvents(ctx, now.Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var keys []string
	rows, _ := st.Pool.Query(ctx, `SELECT key FROM host_events ORDER BY key`)
	for rows.Next() {
		var k string
		rows.Scan(&k)
		keys = append(keys, k)
	}
	rows.Close()
	if strings.Join(keys, ",") != "a1,a2,d1,p1,su1,~baseline|auth" {
		t.Fatalf("after pruning: %v", keys)
	}
}
