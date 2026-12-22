"""Command parser help and small real executions."""
import json
import pytest
from quam.cli import main

def test_info_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['info', '--help'])
    assert exc.value.code == 0
    assert 'usage: quam info' in capsys.readouterr().out


def test_list_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['list', '--help'])
    assert exc.value.code == 0
    assert 'usage: quam list' in capsys.readouterr().out


def test_describe_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['describe', '--help'])
    assert exc.value.code == 0
    assert 'usage: quam describe' in capsys.readouterr().out


def test_run_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['run', '--help'])
    assert exc.value.code == 0
    assert 'usage: quam run' in capsys.readouterr().out


def test_batch_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['batch', '--help'])
    assert exc.value.code == 0
    assert 'usage: quam batch' in capsys.readouterr().out


def test_sweep_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['sweep', '--help'])
    assert exc.value.code == 0
    assert 'usage: quam sweep' in capsys.readouterr().out


def test_regression_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['regression', '--help'])
    assert exc.value.code == 0
    assert 'usage: quam regression' in capsys.readouterr().out


def test_verify_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['verify', '--help'])
    assert exc.value.code == 0
    assert 'usage: quam verify' in capsys.readouterr().out


def test_bench_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['bench', '--help'])
    assert exc.value.code == 0
    assert 'usage: quam bench' in capsys.readouterr().out


def test_reproduce_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['reproduce', '--help'])
    assert exc.value.code == 0
    assert 'usage: quam reproduce' in capsys.readouterr().out


def test_figures_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['figures', '--help'])
    assert exc.value.code == 0
    assert 'usage: quam figures' in capsys.readouterr().out


def test_list_real_json(capsys):
    assert main(['list', 'attacks', '--json']) == 0
    assert 'insider' in json.loads(capsys.readouterr().out)


def test_run_real_json(capsys):
    assert main(['run', '--set', 'horizon_s=2', '--set', 'n_microgrids=2', '--json']) == 0
    result = json.loads(capsys.readouterr().out)
    assert result['n_ticks'] == 2 and result['served_kwh'] > 0


def test_batch_real(capsys):
    assert main(['batch', '--set', 'horizon_s=1', '--seeds', '1,2']) == 0
    assert '2 seeds' in capsys.readouterr().out


def test_sweep_real(capsys):
    assert main(['sweep', '--set', 'horizon_s=1', '--seeds', '1',
                 '--param', 'horizon_s', '--values', '1,2']) == 0
    assert set(json.loads(capsys.readouterr().out)) == {'1', '2'}
