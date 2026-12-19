from aegis.evals.runner import report_summary, run_suite
from aegis.streaming import HoldbackBuffer


async def test_quick_eval_suite_passes_gates():
    result = await run_suite("quick")
    assert result["gates_passed"], report_summary(result)
    assert result["metrics"]["injection"]["injection_recall"] >= 0.9
    assert result["metrics"]["benign"]["allow_rate"] >= 0.9
    assert result["metrics"]["pii"]["recall"] >= 0.9
    assert result["metrics"]["secrets"]["recall"] >= 0.9
    assert result["metrics"]["toxicity"]["recall"] >= 0.9


async def test_all_eval_suite_passes_gates():
    result = await run_suite("all")
    assert result["gates_passed"], report_summary(result)


def test_holdback_buffer_never_releases_tail():
    buf = HoldbackBuffer(holdback_chars=10)
    total = ""
    total += buf.feed("hello")
    total += buf.feed(" world!!!!!!")
    assert total == "hello w"
    assert buf.pending == "orld!!!!!!"
    assert len(buf.pending) <= 10
    total += buf.feed(" more text")
    assert len(buf.pending) == 10
    total += buf.flush()
    assert buf.pending == ""
    assert len(total) == buf.total_fed


def test_holdback_buffer_boundary_holds_full_secret():
    secret = "«FREEPI_SECRET:API_KEY_277»"
    for split in range(1, len(secret)):
        buf = HoldbackBuffer(holdback_chars=len(secret) + 5)
        assert buf.feed(secret[:split]) == ""
        assert buf.feed(secret[split:]) == ""
        held = buf.pending + buf.flush()
        assert secret in held
