import os
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="aegis-tests-"))
os.environ.setdefault("AEGIS_ENV", "test")
os.environ.setdefault("AEGIS_DATABASE_URL", f"sqlite+aiosqlite:///{_TMP / 'test.db'}")
os.environ.setdefault("AEGIS_SECRET_KEY", "test-secret-key-for-unit-tests-only-000000")
os.environ.setdefault("AEGIS_AUTO_GENERATE_KEY", "false")

from aegis.config import reset_settings_cache  # noqa: E402

reset_settings_cache()
