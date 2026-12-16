package policy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"golang.org/x/sys/unix"
	"modernc.org/sqlite"
)

const ledgerApplicationID = 0x43414c55
const LedgerVersion = 3
const sourceSchema = `CREATE TABLE source_ips (
 user_id TEXT NOT NULL, inbound_id TEXT NOT NULL, address TEXT NOT NULL,
 binding TEXT NOT NULL DEFAULT (lower(hex(randomblob(16)))),
 PRIMARY KEY(user_id,inbound_id,address)
) STRICT;`
const ledgerSchema = `CREATE TABLE traffic_days (
 day INTEGER PRIMARY KEY,
 rx INTEGER NOT NULL CHECK (rx >= 0),
 tx INTEGER NOT NULL CHECK (tx >= 0)
) STRICT;
CREATE TABLE usage_accounts (
 user_uuid TEXT NOT NULL CHECK (length(user_uuid) > 0),
 inbound_id TEXT NOT NULL CHECK (length(inbound_id) > 0),
 uplink INTEGER NOT NULL CHECK (uplink >= 0),
 downlink INTEGER NOT NULL CHECK (downlink >= 0),
 billed_bytes INTEGER NOT NULL CHECK (billed_bytes >= 0),
 period_start TEXT NOT NULL,
 next_reset TEXT NOT NULL,
 reset_sequence TEXT NOT NULL,
 connections INTEGER NOT NULL CHECK (connections >= 0),
 state TEXT NOT NULL CHECK (state IN ('active', 'pending', 'expired', 'exhausted', 'revoked')),
 PRIMARY KEY (user_uuid, inbound_id)
) STRICT;`

const upsertUsage = `INSERT INTO usage_accounts
 (user_uuid,inbound_id,uplink,downlink,billed_bytes,period_start,next_reset,reset_sequence,connections,state)
 VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT (user_uuid,inbound_id) DO UPDATE SET
 uplink=excluded.uplink,downlink=excluded.downlink,billed_bytes=excluded.billed_bytes,
 period_start=excluded.period_start,next_reset=excluded.next_reset,
 reset_sequence=excluded.reset_sequence,connections=excluded.connections,state=excluded.state`

type ledgerStore struct {
	db   *sql.DB
	lock *os.File
}

func privateFile(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = os.ErrPermission
	}
	if err == nil {
		err = f.Chmod(0600)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Keep the file lock while isolating a corrupt SQLite database and its sidecars.
func openLedger(path string) (_ *ledgerStore, result batch, resultErr error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, result, err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, result, err
	}
	lock, err := privateFile(path+".lock", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, result, err
	}
	store := &ledgerStore{lock: lock}
	defer func() {
		if resultErr != nil {
			_ = store.close()
		}
	}()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, result, fmt.Errorf("ledger already open")
	}
	result, err = store.open(path)
	var sqliteErr *sqlite.Error
	if errors.Is(err, errInvalidLedger) || errors.As(err, &sqliteErr) && (sqliteErr.Code()&255 == 11 || sqliteErr.Code()&255 == 26) {
		slog.Warn("Rebuilding damaged usage database from authorization baselines", "event", "billing.load", "cause", logging.Cause(err))
		if store.db != nil {
			if err = store.db.Close(); err != nil {
				return nil, result, err
			}
		}
		backup, err := os.MkdirTemp(filepath.Dir(path), ".usage-damaged-*")
		if err != nil {
			return nil, result, err
		}
		for _, suffix := range []string{"-wal", "-shm", "-journal", ""} {
			if err = os.Rename(path+suffix, filepath.Join(backup, filepath.Base(path)+suffix)); err != nil && !os.IsNotExist(err) {
				return nil, result, err
			}
		}
		result, err = store.open(path)
		if err != nil {
			return nil, result, err
		}
		return store, result, nil
	}
	if err != nil {
		return nil, result, err
	}
	return store, result, nil
}

var errInvalidLedger = errors.New("invalid usage database")

func (store *ledgerStore) open(path string) (result batch, err error) {
	f, err := privateFile(path, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return result, err
	}
	if err = f.Close(); err != nil {
		return result, err
	}
	uri := url.URL{Scheme: "file", Path: path}
	q := url.Values{"mode": {"rw"}, "_txlock": {"immediate"}, "_pragma": {"busy_timeout(5000)", "synchronous(NORMAL)", "wal_autocheckpoint(1000)", "journal_size_limit(16777216)"}}
	uri.RawQuery = q.Encode()
	store.db, err = sql.Open("sqlite", uri.String())
	if err != nil {
		return result, logging.Stage("open_sqlite", err)
	}
	store.db.SetMaxOpenConns(1)
	store.db.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var appID, version, tables int
	for _, item := range []struct {
		query string
		dest  *int
	}{
		{"PRAGMA application_id", &appID}, {"PRAGMA user_version", &version},
		{"SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'", &tables},
	} {
		if err = store.db.QueryRowContext(ctx, item.query).Scan(item.dest); err != nil {
			return result, logging.Stage("read_schema", err)
		}
	}
	initialized := appID == ledgerApplicationID && version >= 1 && version <= LedgerVersion
	if !initialized && (appID != 0 || version != 0 || tables != 0) {
		return result, fmt.Errorf("unsupported ledger schema")
	}
	if initialized && tables != 3 {
		return result, errInvalidLedger
	}
	var check string
	if err = store.db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&check); err != nil {
		return result, logging.Stage("integrity_check", err)
	}
	if check != "ok" {
		return result, errInvalidLedger
	}
	var mode string
	if err = store.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil {
		return result, logging.Stage("enable_wal", err)
	}
	if mode != "wal" {
		return result, fmt.Errorf("ledger WAL unavailable")
	}
	if version != LedgerVersion {
		if err = store.initialize(ctx, initialized); err != nil {
			return result, logging.Stage("initialize_ledger", err)
		}
	}
	return store.load(ctx)
}

func (s *ledgerStore) initialize(ctx context.Context, upgrade bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if upgrade {
		if _, err = tx.ExecContext(ctx, `ALTER TABLE usage_accounts RENAME TO old_accounts;`); err != nil {
			return err
		}
	} else if _, err = tx.ExecContext(ctx, sourceSchema); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, ledgerSchema); err != nil {
		return err
	}
	if upgrade {
		// Versions 1 and 2 stored directional counters in a JSON column.
		if _, err = tx.ExecContext(ctx, `INSERT INTO usage_accounts
            SELECT user_uuid,inbound_id,uplink,downlink,billed_bytes,period_start,next_reset,reset_sequence,connections,state FROM old_accounts;
            INSERT INTO traffic_days SELECT CAST(key AS INTEGER), value->>'rx', value->>'tx'
            FROM ledger_meta, json_each(traffic_days) WHERE value->>'rx' IS NOT NULL AND value->>'tx' IS NOT NULL;
            DROP TABLE old_accounts; DROP TABLE ledger_meta;`); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_source_ips_binding ON source_ips(user_id, inbound_id, binding);
        PRAGMA application_id=%d; PRAGMA user_version=%d`, ledgerApplicationID, LedgerVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

func validUsage(u Usage) error {
	id, err := strconv.ParseUint(u.InboundID, 10, 63)
	_, resetErr := strconv.ParseUint(u.ResetSequence, 10, 63)
	if err != nil || id == 0 || resetErr != nil || u.UserUUID == "" || strings.Contains(u.UserUUID, ":") || u.Uplink < 0 || u.Downlink < 0 || u.Billed < 0 || u.Connections < 0 || u.PeriodStart.IsZero() {
		return errInvalidLedger
	}
	switch u.State {
	case "active", "pending", "expired", "exhausted", "revoked":
	default:
		return errInvalidLedger
	}
	return nil
}

func (s *ledgerStore) load(ctx context.Context) (batch, error) {
	b := batch{Records: map[string]Usage{}, Traffic: TrafficDays{}}
	days, err := s.db.QueryContext(ctx, "SELECT day,rx,tx FROM traffic_days")
	if err != nil {
		return b, err
	}
	defer days.Close()
	for days.Next() {
		var day int64
		var count DayTraffic
		if err = days.Scan(&day, &count.Rx, &count.Tx); err != nil {
			return b, err
		}
		b.Traffic[day] = count
	}
	if err = days.Err(); err != nil {
		return b, err
	}
	if !b.Traffic.valid() {
		return b, errInvalidLedger
	}
	rows, err := s.db.QueryContext(ctx, selectUsage)
	if err != nil {
		return b, err
	}
	defer rows.Close()
	for rows.Next() {
		u, err := scanUsage(rows)
		if err != nil {
			return b, err
		}
		b.Records[key(u.UserUUID, u.InboundID)] = u
	}
	if err = rows.Err(); err != nil {
		return b, err
	}
	return b, nil
}

const selectUsage = `SELECT user_uuid,inbound_id,uplink,downlink,billed_bytes,period_start,next_reset,reset_sequence,connections,state FROM usage_accounts`

func scanUsage(row interface{ Scan(...any) error }) (Usage, error) {
	var u Usage
	var period, next string
	err := row.Scan(&u.UserUUID, &u.InboundID, &u.Uplink, &u.Downlink, &u.Billed, &period, &next, &u.ResetSequence, &u.Connections, &u.State)
	if err != nil {
		return u, err
	}
	u.PeriodStart, err = time.Parse(time.RFC3339Nano, period)
	if err != nil {
		return u, errInvalidLedger
	}
	u.NextReset, err = time.Parse(time.RFC3339Nano, next)
	if err != nil {
		return u, errInvalidLedger
	}
	return u, validUsage(u)
}

func writeAccounts(ctx context.Context, tx *sql.Tx, b batch) error {
	stmt, err := tx.PrepareContext(ctx, upsertUsage)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, u := range b.Records {
		if _, err = stmt.ExecContext(ctx, u.UserUUID, u.InboundID, u.Uplink, u.Downlink, u.Billed, u.PeriodStart.UTC().Format(time.RFC3339Nano), u.NextReset.UTC().Format(time.RFC3339Nano), u.ResetSequence, u.Connections, u.State); err != nil {
			return err
		}
	}
	return nil
}

func (s *ledgerStore) commit(b batch) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return logging.Stage("begin_transaction", err)
	}
	defer tx.Rollback()
	for _, day := range b.RemovedDays {
		if _, err = tx.ExecContext(ctx, "DELETE FROM traffic_days WHERE day = ?", day); err != nil {
			return err
		}
	}
	for day, count := range b.Traffic {
		if _, err = tx.ExecContext(ctx, "INSERT INTO traffic_days(day,rx,tx) VALUES (?,?,?) ON CONFLICT(day) DO UPDATE SET rx=excluded.rx, tx=excluded.tx", day, count.Rx, count.Tx); err != nil {
			return err
		}
	}
	if err = writeAccounts(ctx, tx, b); err != nil {
		return logging.Stage("write_accounts", err)
	}
	return logging.Stage("commit_transaction", tx.Commit())
}

func (s *ledgerStore) checkpoint() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var busy, pages, done int
	err := s.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)").Scan(&busy, &pages, &done)
	if err != nil {
		// Committed WAL remains authoritative; a checkpoint is not a usage commit.
		logging.Failure("billing.checkpoint", "cause", logging.Cause(err))
	} else {
		logging.Recovered("billing.checkpoint")
	}
}

func (s *ledgerStore) close() error {
	var err error
	if s.db != nil {
		err = s.db.Close()
	}
	// Closing the descriptor releases flock; never unlink the lock's inode.
	if s.lock != nil {
		if closeErr := s.lock.Close(); err == nil {
			err = closeErr
		}
	}
	return err
}
