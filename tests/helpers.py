from __future__ import annotations

import json
import shutil
from pathlib import Path


SOURCE_ROOT = Path(__file__).resolve().parents[1]


def make_test_project(root: Path) -> Path:
    project = root / "project"
    data = project / "data"
    frontend = project / "frontend"
    data.mkdir(parents=True)
    frontend.mkdir(parents=True)
    for name in ("knowledge_base.json", "user_labels.json", "settings.json"):
        shutil.copy2(SOURCE_ROOT / "data" / name, data / name)
    key_file = root / "fake-deepseek.txt"
    key_file.write_text("https://api.deepseek.com\nmodel: deepseek-v4-flash\nsk-test-secret-1234567890\n", encoding="utf-8")
    settings = json.loads((data / "settings.json").read_text(encoding="utf-8"))
    settings["ai"]["credential_file"] = str(key_file)
    settings["scan"].update(
        {
            "minimum_folder_mb": 1,
            "large_file_mb": 1,
            "max_folder_depth": 8,
            "progress_every_files": 1000,
            "max_directory_rows": 500,
            "max_large_files": 100,
        }
    )
    settings["cleanup"]["execution_enabled"] = False
    settings["cleanup"]["quarantine_root"] = str(root / "quarantine")
    (data / "settings.json").write_text(json.dumps(settings, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (frontend / "index.html").write_text("<!doctype html><meta charset='utf-8'><title>盘识</title>", encoding="utf-8")
    return project
