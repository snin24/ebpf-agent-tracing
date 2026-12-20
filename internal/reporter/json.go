package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"agent-fstrace/internal/model"
)

// WriteJSON 将完整追踪报告以格式化 JSON 写入指定文件。
func WriteJSON(outputPath string, rep model.Report) error {
	if dir := filepath.Dir(outputPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory: %w", err)
		}
	}

	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json report: %w", err)
	}
	data = append(data, '\n')

	if err := os.WriteFile(outputPath, data, 0o644); err != nil {
		return fmt.Errorf("write json report: %w", err)
	}
	return nil
}
