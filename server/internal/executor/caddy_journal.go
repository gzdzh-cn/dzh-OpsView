package executor

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/security"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type caddyJournalCursor struct {
	Instance string `json:"instance"`
	Clear    int64  `json:"clear"`
	Journal  string `json:"journal,omitempty"`
	Since    int64  `json:"since,omitempty"`
}

type caddyJournalEntry struct {
	Cursor string `json:"cursor"`
	Text   string `json:"text"`
}

var journalCursorPattern = regexp.MustCompile(`^[A-Za-z0-9;=_-]{1,512}$`)

func (c caddyJournalCursor) encode() string {
	data, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeCaddyCursor(raw, instance string) (c caddyJournalCursor, err error) {
	if len(raw) <= 1024 {
		data, decodeErr := base64.RawURLEncoding.DecodeString(raw)
		if decodeErr == nil && json.Unmarshal(data, &c) == nil && c.Instance == instance && c.Clear >= 0 &&
			(c.Since > 0 && c.Journal == "" || c.Since == 0 && journalCursorPattern.MatchString(c.Journal)) {
			return c, nil
		}
	}
	return c, errors.New("日志游标无效，请刷新日志")
}

func (e *Engine) caddyClearPath(r model.Resource) (string, error) {
	if !logic.Name.MatchString(r.ID) {
		return "", errors.New("Caddy 实例标识无效")
	}
	return safePath(e.Root, filepath.Join("caddy-log-positions", r.ID))
}

func (e *Engine) clearCaddyJournal(r model.Resource) (model.Config, error) {
	path, err := e.caddyClearPath(r)
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().UnixMicro()
	if err = security.WriteAtomic(path, []byte(strconv.FormatInt(cutoff, 10)), 0600); err != nil {
		return nil, err
	}
	return model.Config{"cleared": true}, nil
}

func (e *Engine) caddyJournal(ctx context.Context, r model.Resource, p model.Config) (model.Config, error) {
	if p.String("archive") != "" {
		return nil, errors.New("系统日志没有面板归档")
	}
	_, unit, _, err := e.softwareLogTarget(r, p)
	if err != nil {
		return nil, err
	}
	q, err := parseLogQuery(p)
	if err != nil {
		return nil, err
	}
	if p.String("limit") == "" {
		q.limit = 200
	}
	// Bound records and bytes even when the system journal is large.
	q.limit = min(200, q.limit)
	before, after := p.String("before"), p.String("after")
	if before != "" && after != "" {
		return nil, errors.New("一次只能向一个方向读取日志")
	}
	path, err := e.caddyClearPath(r)
	if err != nil {
		return nil, err
	}
	var cutoff int64
	if data, readErr := os.ReadFile(path); readErr == nil {
		cutoff, err = strconv.ParseInt(string(data), 10, 64)
		if err != nil || cutoff <= 0 {
			return nil, errors.New("无法读取该实例的日志清除位置")
		}
	} else if !os.IsNotExist(readErr) {
		return nil, readErr
	}
	var anchor caddyJournalCursor
	if raw := before + after; raw != "" {
		anchor, err = decodeCaddyCursor(raw, r.ID)
		if err != nil {
			return nil, err
		}
		if anchor.Clear != cutoff {
			return model.Config{"reset": true, "content": "", "entries": []caddyJournalEntry{}}, nil
		}
		if before != "" && anchor.Journal == "" {
			return nil, errors.New("旧日志游标无效")
		}
	}
	started := time.Now().UnixMicro()
	args := []string{"--unit=" + unit, "--no-pager", "--quiet", "--output=json", "--output-fields=MESSAGE,PRIORITY"}
	if after == "" {
		args = append(args, "--reverse")
	}
	switch {
	case before != "":
		args = append(args, "--cursor="+anchor.Journal)
	case after != "" && anchor.Journal != "":
		args = append(args, "--after-cursor="+anchor.Journal)
	default:
		if since := max(cutoff, anchor.Since, q.since.UnixMicro()); since > 0 {
			args = append(args, "--since="+fmt.Sprintf("@%d.%06d", since/1e6, since%1e6))
		}
	}
	if !q.until.IsZero() {
		args = append(args, "--until="+q.until.Format(time.RFC3339Nano))
	}
	rows, more, err := readJournalPage(ctx, args, anchor.Journal, after == "", cutoff, q.limit)
	if err != nil {
		return nil, err
	}
	if after == "" {
		slices.Reverse(rows)
	}
	position := caddyJournalCursor{Instance: r.ID, Clear: cutoff}
	next := after
	if len(rows) > 0 {
		position.Journal = rows[len(rows)-1].Cursor
		next = position.encode()
	} else if next == "" {
		position.Since = max(cutoff, started)
		next = position.encode()
	}
	previous := ""
	if after == "" && len(rows) > 0 && more {
		position.Journal, position.Since = rows[0].Cursor, 0
		previous = position.encode()
	}
	entries := []caddyJournalEntry{}
	lines := []string{}
	var credentials []model.Resource
	if len(rows) > 0 {
		credentials = append(e.states(), r)
	}
	for _, row := range rows {
		at := time.UnixMicro(row.At)
		if !q.since.IsZero() && at.Before(q.since) || !q.until.IsZero() && at.After(q.until) ||
			q.level != "" && row.Level != q.level {
			continue
		}
		message := security.MaskLog(row.Message, credentials)
		message = logURLSecret.ReplaceAllString(message, "$1[已隐藏]@")
		message = logQuerySecret.ReplaceAllString(message, "$1[已隐藏]")
		line := fmt.Sprintf("%s [%s] %s", at.Format(time.RFC3339Nano), row.Level, message)
		if q.search != "" && !strings.Contains(strings.ToLower(line), strings.ToLower(q.search)) {
			continue
		}
		entries = append(entries, caddyJournalEntry{Cursor: row.Cursor, Text: line})
		lines = append(lines, line)
	}
	return model.Config{"entries": entries, "content": strings.Join(lines, "\n"), "count": len(entries),
		"before": previous, "after": next, "hasNewer": after != "" && more}, nil
}

type caddyJournalRow struct {
	Cursor, Level, Message string
	At                     int64
}

func readJournalPage(ctx context.Context, args []string, anchor string, reverse bool, cutoff int64, limit int) ([]caddyJournalRow, bool, error) {
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(readCtx, "journalctl", args...)
	isolateProcess(cmd)
	reader, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false, err
	}
	if err = cmd.Start(); err != nil {
		return nil, false, errors.New("无法启动 systemd 日志读取")
	}
	levels := []string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}
	rows := make([]caddyJournalRow, 0, limit)
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 8192), softwareLogWindow)
	more, stopped := false, false
	for size := 0; scanner.Scan(); {
		var entry struct {
			Cursor    string          `json:"__CURSOR"`
			Priority  string          `json:"PRIORITY"`
			Timestamp string          `json:"__REALTIME_TIMESTAMP"`
			Message   json.RawMessage `json:"MESSAGE"`
		}
		if json.Unmarshal(scanner.Bytes(), &entry) != nil || entry.Cursor == anchor || !journalCursorPattern.MatchString(entry.Cursor) {
			continue
		}
		at, err := strconv.ParseInt(entry.Timestamp, 10, 64)
		if err != nil {
			continue
		}
		if at <= cutoff {
			if reverse {
				stopped = true
				break
			}
			continue
		}
		if len(rows) == limit || len(rows) > 0 && size+len(scanner.Bytes()) > softwareLogWindow {
			more, stopped = true, true
			break
		}
		var message string
		if json.Unmarshal(entry.Message, &message) != nil {
			message = "日志正文不可显示"
		}
		level := "info"
		if n, err := strconv.Atoi(entry.Priority); err == nil && n >= 0 && n < len(levels) {
			level = levels[n]
		}
		rows = append(rows, caddyJournalRow{Cursor: entry.Cursor, At: at, Level: level, Message: message})
		size += len(scanner.Bytes())
	}
	if stopped || scanner.Err() != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	if scanner.Err() != nil || (!stopped && waitErr != nil) || ctx.Err() != nil {
		return nil, false, errors.New("无法读取 systemd 日志")
	}
	return rows, more, nil
}
