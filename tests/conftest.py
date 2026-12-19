import os
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="aegis-tests-"))
os.environ.setdefault("AEGIS_ENV", "test")
os.environ.setdefault("AEGIS_DATABASE_URL", f"sqlite+aiosqlite:///{_TMP / 'test.db'}")
os.environ.setdefault("AEGIS_SECRET_KEY", "test-secret-key-for-unit-tests-only-000000")
os.environ.setdefault("AEGIS_AUTO_GENERATE_KEY", "false")
os.environ.setdefault("AEGIS_BOOTSTRAP_API_KEY", "aegis_test_0123456789abcdef")
os.environ.setdefault("AEGIS_RATE_LIMIT_PER_MINUTE", "10000")
os.environ.setdefault("AEGIS_CACHE_ENABLED", "false")
os.environ.setdefault("AEGIS_BREAKER_ENABLED", "false")

from aegis.config import reset_settings_cache  # noqa: E402

reset_settings_cache()
