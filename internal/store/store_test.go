package store

import (
	"context"
	"os"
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
