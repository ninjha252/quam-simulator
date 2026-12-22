"""Check verification results and report serialization without artifacts."""
import pytest
from quam.verify.runner import markdown_table, _failed_row
from quam.verify import checks_comms, checks_quantum


def test_markdown_header():
    text = markdown_table([])
    assert '| id | module |' in text and 'verdict' in text


def test_markdown_escapes_delimiters():
    text = markdown_table([{'notes': 'a|b\nc'}])
    assert 'a\\|b c' in text


def test_failed_check_visible():
    row = _failed_row('unit', 'power', ValueError('bad'), 0)
    assert row['verdict'] == 'FAIL' and 'ValueError: bad' in row['notes']


def test_queue_formula_verification():
    row = checks_comms.queue_formula(quick=True)
    assert row['verdict'] == 'PASS' and len(row['measured']) == 9


def test_finite_key_verification():
    pytest.importorskip('scipy')
    row = checks_quantum.finite_key(quick=True)
    assert row['verdict'] == 'reference UNVERIFIED'
    for point in row['measured']['block_sweep']:
        assert point['relative_difference'] <= .01
        assert point['independent_upper_qber'] == pytest.approx(point['model_upper_qber'], abs=1e-12)
    for point in row['measured']['exact_coverage']:
        assert point['worst_violation_probability'] <= point['epsilon'] + 1e-12


def test_qsdc_verification(tmp_path, monkeypatch):
    import json
    monkeypatch.setattr(checks_quantum, '__file__', str(tmp_path / 'quam' / 'verify' / 'checks_quantum.py'))
    artifact = tmp_path / 'results' / 'c3' / 'r2' / 'tables.json'
    artifact.parent.mkdir(parents=True)
    from quam.hybrid.modes import QSDCChannel
    channel = QSDCChannel(saturation='flat')
    artifact.write_text(json.dumps({'m5_times': [
        {'saturation': 'flat', 'distance_km': d, 'rate_bps': channel.rate(d)}
        for d in (30, 100)]}))
    assert checks_quantum.qsdc(quick=True)['verdict'] == 'PASS'


def test_qsdc_missing_reference_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(checks_quantum, '__file__', str(tmp_path / 'quam' / 'verify' / 'checks_quantum.py'))
    row = checks_quantum.qsdc(quick=True)
    assert row['verdict'] == 'SKIPPED' and 'absent' in row['notes']
