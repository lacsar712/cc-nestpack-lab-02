# -*- coding: utf-8 -*-
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from seed import ensure_fixtures  # noqa: E402

# 联测依赖 NEST1 试档落盘（clean.bin 等），测试启动前确保一次
ensure_fixtures()
