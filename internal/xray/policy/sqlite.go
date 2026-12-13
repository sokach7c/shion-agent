package policy

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

const ledgerApplicationID = 0x43414c55
const LedgerVersion = 2
const sourceSchema = `CREATE TABLE source_ips (
 user_id TEXT NOT NULL, inbound_id TEXT NOT NULL, address TEXT NOT NULL,
 binding TEXT NOT NULL DEFAULT (lower(hex(randomblob(16)))),
 PRIMARY KEY(user_id,inbound_id,address)
) STRICT;`
const ledgerSchema = `CREATE TABLE ledger_meta (
 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
 generation TEXT NOT NULL CHECK (length(generation) = 32),
 sequence INTEGER NOT NULL CHECK (sequence > 0),
 recovery_id TEXT NOT NULL,
 recovery_digest TEXT NOT NULL,
 recovered_stopped INTEGER NOT NULL CHECK (recovered_stopped IN (0, 1)),
 traffic_days TEXT NOT NULL DEFAULT '{}'
) STRICT;
CREATE TABLE usage_accounts (
 user_uuid TEXT NOT NULL CHECK (length(user_uuid) > 0),
 inbound_id TEXT NOT NULL CHECK (length(inbound_id) > 0),
 uplink INTEGER NOT NULL CHECK (uplink >= 0),
 downlink INTEGER NOT NULL CHECK (downlink >= 0),
 billed_bytes INTEGER NOT NULL CHECK (billed_bytes >= 0),
 remainder INTEGER NOT NULL CHECK (remainder >= 0 AND remainder < 10000),
 period_start TEXT NOT NULL,
 next_reset TEXT NOT NULL,
 reset_sequence TEXT NOT NULL,
 connections INTEGER NOT NULL CHECK (connections >= 0),
 state TEXT NOT NULL CHECK (state IN ('active', 'pending', 'expired', 'exhausted', 'revoked')),
 archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0,1)),
 PRIMARY KEY (user_uuid, inbound_id)
) STRICT;` + sourceSchema

const upsertUsage = `INSERT INTO usage_accounts
 (user_uuid,inbound_id,uplink,downlink,billed_bytes,remainder,period_start,next_reset,reset_sequence,connections,state,archived)
 VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (user_uuid,inbound_id) DO UPDATE SET
 uplink=excluded.uplink,downlink=excluded.downlink,billed_bytes=excluded.billed_bytes,
 remainder=excluded.remainder,period_start=excluded.period_start,next_reset=excluded.next_reset,
 reset_sequence=excluded.reset_sequence,connections=excluded.connections,state=excluded.state,archived=excluded.archived`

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

// openLedger opens the single-process usage ledger. SQLite provides atomicity and
// crash recovery; a lost database is detected by the controller through the
// ledger generation, so no side-car marker files are kept.
func openLedger(path string) (_ *ledgerStore, result batch, restored bool, resultErr error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, result, false, err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, result, false, err
	}
	lock, err := privateFile(path+".lock", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, result, false, err
	}
	store := &ledgerStore{lock: lock}
	defer func() {
		if resultErr != nil {
			_ = store.close()
		}
	}()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, result, false, fmt.Errorf("ledger already open")
	}
	f, err := privateFile(path, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, result, false, err
	}
	if err = f.Close(); err != nil {
		return nil, result, false, err
	}
	uri := url.URL{Scheme: "file", Path: path}
	q := url.Values{"mode": {"rw"}, "_txlock": {"immediate"}, "_pragma": {"busy_timeout(5000)", "synchronous(FULL)", "wal_autocheckpoint(1000)", "journal_size_limit(16777216)"}}
	uri.RawQuery = q.Encode()
	store.db, err = sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, result, false, logging.Stage("open_sqlite", err)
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
		{"SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'", &tables},
	} {
		if err = store.db.QueryRowContext(ctx, item.query).Scan(item.dest); err != nil {
			return nil, result, false, logging.Stage("read_schema", err)
		}
	}
	initialized := appID == ledgerApplicationID && (version == 1 || version == LedgerVersion) && tables == 3
	if !initialized && (appID != 0 || version != 0 || tables != 0) {
		return nil, result, false, fmt.Errorf("unsupported ledger schema")
	}
	var check string
	if err = store.db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&check); err != nil {
		return nil, result, false, logging.Stage("integrity_check", err)
	}
	if check != "ok" {
		return nil, result, false, fmt.Errorf("ledger integrity check failed")
	}
	var mode string
	if err = store.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil {
		return nil, result, false, logging.Stage("enable_wal", err)
	}
	if mode != "wal" {
		return nil, result, false, fmt.Errorf("ledger WAL unavailable")
	}
	if initialized {
		if version == 1 {
			if _, err = store.db.ExecContext(ctx, `BEGIN IMMEDIATE; ALTER TABLE usage_accounts ADD COLUMN archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0,1)); PRAGMA user_version=2; COMMIT;`); err != nil {
				return nil, result, false, logging.Stage("upgrade_ledger", err)
			}
		}
		result, err = store.load(ctx)
		// An empty freshly created database is not proof that a cached grant
		// ever had a matching ledger, even after a crash and restart.
		restored = result.RecoveryID != "" || result.Sequence > 1
	} else {
		seed := make([]byte, 16)
		if _, err = rand.Read(seed); err == nil {
			result = batch{Generation: hex.EncodeToString(seed), Sequence: 1, Records: map[string]Usage{}, Traffic: TrafficDays{}}
			err = store.initialize(ctx, result)
		}
	}
	if err != nil {
		return nil, result, false, logging.Stage("load_ledger", err)
	}
	return store, result, restored, nil
}

func validBatch(b batch) error {
	raw, err := hex.DecodeString(b.Generation)
	if err != nil || len(raw) != 16 || b.Sequence == 0 || b.Sequence > 1<<63-1 {
		return fmt.Errorf("invalid ledger frame")
	}
	if (b.RecoveryID == "") != (b.RecoveryDigest == "") {
		return fmt.Errorf("invalid ledger frame")
	}
	if b.RecoveryID != "" {
		id, err := strconv.ParseUint(b.RecoveryID, 10, 63)
		digest, digestErr := hex.DecodeString(b.RecoveryDigest)
		if err != nil || id == 0 || digestErr != nil || len(digest) != 32 {
			return fmt.Errorf("invalid ledger frame")
		}
	}
	for k, u := range b.Records {
		if k != key(u.UserUUID, u.InboundID) {
			return fmt.Errorf("invalid usage")
		}
		if err := validUsage(u); err != nil {
			return err
		}
	}
	return nil
}

func validUsage(u Usage) error {
	id, err := strconv.ParseUint(u.InboundID, 10, 63)
	_, resetErr := strconv.ParseUint(u.ResetSequence, 10, 63)
	if err != nil || id == 0 || resetErr != nil || u.UserUUID == "" || strings.Contains(u.UserUUID, ":") || u.Uplink < 0 || u.Downlink < 0 || u.Billed < 0 || u.Remainder < 0 || u.Remainder >= 10000 || u.Connections < 0 || u.PeriodStart.IsZero() {
		return fmt.Errorf("invalid usage")
	}
	switch u.State {
	case "active", "pending", "expired", "exhausted", "revoked":
	default:
		return fmt.Errorf("invalid usage")
	}
	return nil
}

func (s *ledgerStore) load(ctx context.Context) (batch, error) {
	b := batch{Records: map[string]Usage{}}
	var traffic string
	err := s.db.QueryRowContext(ctx, `SELECT traffic_days,generation,sequence,recovery_id,recovery_digest,recovered_stopped FROM ledger_meta WHERE singleton=1`).Scan(&traffic, &b.Generation, &b.Sequence, &b.RecoveryID, &b.RecoveryDigest, &b.RecoveredStopped)
	if err != nil {
		return b, err
	}
	var days map[int64]map[string]string
	if json.Unmarshal([]byte(traffic), &days) != nil || days == nil {
		return b, fmt.Errorf("invalid client traffic ledger")
	}
	migrated := false
	for _, day := range days {
		if old, ok := day["bytes"]; ok && len(day) == 1 {
			delete(day, "bytes")
			day["rx"], day["tx"], day["legacy"] = "0", "0", old
			migrated = true
		}
		if day["rx"] == "" || day["tx"] == "" || len(day) != 2 && (len(day) != 3 || day["legacy"] == "") {
			return b, fmt.Errorf("invalid client traffic fields")
		}
	}
	encoded, err := json.Marshal(days)
	if err != nil || json.Unmarshal(encoded, &b.Traffic) != nil || !b.Traffic.valid() {
		return b, fmt.Errorf("invalid client traffic ledger")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT user_uuid,inbound_id,uplink,downlink,billed_bytes,remainder,period_start,next_reset,reset_sequence,connections,state,archived FROM usage_accounts`)
	if err != nil {
		return b, err
	}
	defer rows.Close()
	for rows.Next() {
		var u Usage
		var period, next string
		if err = rows.Scan(&u.UserUUID, &u.InboundID, &u.Uplink, &u.Downlink, &u.Billed, &u.Remainder, &period, &next, &u.ResetSequence, &u.Connections, &u.State, &u.archived); err != nil {
			return b, err
		}
		if u.PeriodStart, err = time.Parse(time.RFC3339Nano, period); err != nil {
			return b, fmt.Errorf("invalid usage")
		}
		if u.NextReset, err = time.Parse(time.RFC3339Nano, next); err != nil {
			return b, fmt.Errorf("invalid usage")
		}
		b.Records[key(u.UserUUID, u.InboundID)] = u
	}
	if err = rows.Err(); err != nil {
		return b, err
	}
	if migrated {
		b.Sequence++
		return b, s.commit(b, b.Sequence-1)
	}
	return b, validBatch(b)
}

func writeAccounts(ctx context.Context, tx *sql.Tx, b batch) error {
	stmt, err := tx.PrepareContext(ctx, upsertUsage)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, u := range b.Records {
		if _, err = stmt.ExecContext(ctx, u.UserUUID, u.InboundID, u.Uplink, u.Downlink, u.Billed, u.Remainder, u.PeriodStart.UTC().Format(time.RFC3339Nano), u.NextReset.UTC().Format(time.RFC3339Nano), u.ResetSequence, u.Connections, u.State, u.archived); err != nil {
			return err
		}
	}
	return nil
}

func (s *ledgerStore) initialize(ctx context.Context, b batch) error {
	if err := validBatch(b); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, ledgerSchema); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id=%d; PRAGMA user_version=%d", ledgerApplicationID, LedgerVersion)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO ledger_meta(singleton,generation,sequence,recovery_id,recovery_digest,recovered_stopped) VALUES (1,?,?,?,?,?)`, b.Generation, int64(b.Sequence), b.RecoveryID, b.RecoveryDigest, b.RecoveredStopped); err != nil {
		return err
	}
	if err = writeAccounts(ctx, tx, b); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *ledgerStore) commit(b batch, previous uint64) error {
	if err := validBatch(b); err != nil {
		return err
	}
	if b.Sequence <= previous {
		return fmt.Errorf("ledger sequence conflict")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return logging.Stage("begin_transaction", err)
	}
	defer tx.Rollback()
	if b.Traffic != nil {
		raw, err := json.Marshal(b.Traffic)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE ledger_meta SET traffic_days=? WHERE singleton=1`, string(raw)); err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE ledger_meta SET sequence=?,recovery_id=?,recovery_digest=?,recovered_stopped=? WHERE singleton=1 AND generation=? AND sequence=?`, int64(b.Sequence), b.RecoveryID, b.RecoveryDigest, b.RecoveredStopped, b.Generation, int64(previous))
	if err != nil {
		return logging.Stage("write_metadata", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return fmt.Errorf("ledger sequence conflict")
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
