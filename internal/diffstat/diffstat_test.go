package diffstat

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"agent-fstrace/internal/model"
)

func TestComputeLineDiff(t *testing.T) {
	oldLines := []string{"a", "b", "c", "d"}
	newLines := []string{"a", "x", "c", "d", "e"}

	added, deleted := ComputeLineDiff(oldLines, newLines)
	if added != 2 || deleted != 1 {
		t.Fatalf("expected +2/-1, got +%d/-%d", added, deleted)
	}
}

func TestSnapshotCompute(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.txt")
	deleted := filepath.Join(dir, "deleted.txt")
	added := filepath.Join(dir, "added.txt")

	if err := os.WriteFile(existing, []byte("line1\nline2\nline3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(deleted, []byte("old1\nold2\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap := Capture(dir, nil)

	// 修改 existing (+2, -1)，删除 deleted (-2)，新增 added (+3)
	if err := os.WriteFile(existing, []byte("line1\nchanged\nline3\nextra\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(deleted); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(added, []byte("n1\nn2\nn3\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	events := []model.TraceEvent{
		{Timestamp: now, Type: model.EventFileModify, Path: existing},
		{Timestamp: now.Add(time.Second), Type: model.EventFileDelete, Path: deleted},
		{Timestamp: now.Add(2 * time.Second), Type: model.EventFileCreate, Path: added},
	}

	stats, totAdd, totDel := snap.Compute(events)
	if len(stats) != 3 {
		t.Fatalf("expected 3 file stats, got %d", len(stats))
	}
	if totAdd != 5 || totDel != 3 {
		t.Fatalf("expected total +5/-3, got +%d/-%d", totAdd, totDel)
	}
}
