# SPDX-License-Identifier: BSD-3-Clause
"""Behavioral checks for quam.lab (chain, qkd, mac, transient)."""
import pytest

import quam.lab as lab
from quam.core.interfaces import Provider


class Ramp(Provider):
    name = "ramp"

    def setup(self, scenario, rng):
        self.k = 0
        self.slope = scenario.params.get("slope", 0.01)
        self.draw = rng.random()

    def step(self, world):
        self.k += 1
        world.grid.frequency_hz = 60.0 - self.slope * self.k
        world.extra["draw"] = self.draw


def test_run_chain_records_one_value_per_tick():
    world, trace = lab.run_chain([Ramp()], horizon_s=5.0,
                                 record=lambda w: round(w.grid.frequency_hz, 4))
    assert trace == [59.99, 59.98, 59.97, 59.96, 59.95]
    assert world.grid.frequency_hz == pytest.approx(59.95)


def test_run_chain_without_record_gives_empty_trace():
    _, trace = lab.run_chain([Ramp()], horizon_s=3.0)
    assert trace == []


def test_run_chain_params_reach_provider():
    _, trace = lab.run_chain([Ramp()], horizon_s=3.0, params={"slope": 0.5},
                             record=lambda w: w.grid.frequency_hz)
    assert trace == pytest.approx([59.5, 59.0, 58.5])


def test_run_chain_seed_determinism():
    def draw(seed):
        world, _ = lab.run_chain([Ramp()], horizon_s=2.0, seed=seed)
        return world.extra["draw"]

    assert draw(3) == draw(3)
    assert draw(3) != draw(4)


def test_secret_fraction_monotone_and_zero_at_abort():
    for name in lab.protocols():
        threshold = lab.abort_qber(name)
        scan = lab.qber_scan(name, [0.0, 0.01, 0.02, 0.04, threshold, threshold + 0.05])
        values = [p["secret_fraction"] for p in scan]
        assert all(a >= b for a, b in zip(values, values[1:])), name
        assert values[0] > 0.0, name
        assert values[-2] == 0.0 and values[-1] == 0.0, name


def test_abort_thresholds_known_values():
    assert lab.abort_qber("bb84") == pytest.approx(0.11)
    assert lab.abort_qber("six_state") == pytest.approx(0.126)
    assert lab.abort_qber("b92") == pytest.approx(0.065)


def test_protocol_comparison_sorted_and_complete():
    rows = lab.protocol_comparison(qber=0.03)
    assert {r["protocol"] for r in rows} == set(lab.protocols())
    fractions = [r["secret_fraction"] for r in rows]
    assert fractions == sorted(fractions, reverse=True)
    assert all(0.0 <= f <= 1.0 for f in fractions)
    assert lab.protocol_comparison(qber=0.03) == rows


def test_protocol_comparison_subset_and_high_qber():
    rows = lab.protocol_comparison(qber=0.09, protocols_=["bb84", "b92"])
    by_name = {r["protocol"]: r for r in rows}
    assert set(by_name) == {"bb84", "b92"}
    assert by_name["b92"]["secret_fraction"] == 0.0
    assert by_name["bb84"]["secret_fraction"] > 0.0


def test_qber_scan_default_grid():
    scan = lab.qber_scan("bb84")
    assert len(scan) == 29
    assert scan[0]["qber"] == 0.0 and scan[-1]["qber"] == pytest.approx(0.14)


def test_mac_tag_verifies_and_rejects_changes():
    chan = lab.MacChannel(n_bits=32, seed=1)
    otp = bytes([1, 2, 3, 4])
    tag = chan.tag(b"close breaker", otp)
    assert len(tag) == 4
    assert chan.verify(b"close breaker", tag, otp) is True
    assert chan.verify(b"open breaker", tag, otp) is False
    assert chan.verify(b"close breaker", tag, bytes([4, 3, 2, 1])) is False


def test_mac_accepts_text_and_numeric_messages():
    chan = lab.MacChannel(n_bits=32, seed=2)
    otp = bytes(4)
    assert chan.tag("text", otp) == chan.tag(b"text", otp)
    tag = chan.tag([1.0, 2.0], otp)
    assert chan.verify([1.0, 2.0], tag, otp)
    assert not chan.verify([1.0, 3.0], tag, otp)


def test_mac_key_accounting_grows_per_message():
    chan = lab.MacChannel(n_bits=32, seed=3)
    assert chan.key_bits_per_message == 32
    assert chan.key_bits_used == 0
    for i in range(1, 4):
        chan.tag(b"m")
        assert chan.key_bits_used == i * chan.key_bits_per_message
    assert lab.MacChannel().key_bits_per_message == 128


def test_mac_seed_determinism():
    otp = bytes(4)
    assert lab.MacChannel(32, seed=5).tag(b"x", otp) == lab.MacChannel(32, seed=5).tag(b"x", otp)


def test_mac_rejects_zero_bits():
    with pytest.raises(ValueError):
        lab.MacChannel(n_bits=0)


def test_forgery_trial_deterministic_and_within_bound():
    first = lab.forgery_trial(n_bits=8, trials=500, seed=4)
    assert first == lab.forgery_trial(n_bits=8, trials=500, seed=4)
    assert first["bound_2_pow_minus_n"] == 2.0 ** -8
    assert first["observed_rate"] == first["forgeries"] / 500
    # Expected count is about 2; a count above 20 would mean the bound is broken.
    assert first["forgeries"] < 20


def test_forgery_trial_larger_tag_never_forged():
    result = lab.forgery_trial(n_bits=32, trials=300, seed=1)
    assert result["forgeries"] == 0
    assert result["key_bits_per_message"] == 32


def test_frequency_response_flat_without_disturbance():
    out = lab.frequency_response(horizon_s=10.0)
    assert len(out["t_s"]) == len(out["freq_hz"]) == 20
    assert all(f == pytest.approx(60.0) for f in out["freq_hz"])
    assert out["stats"]["rocof_hz_s"] == 0.0


def test_frequency_response_holds_until_disturbance():
    out = lab.frequency_response(gen_loss_kw=100.0, at_s=5.0, horizon_s=20.0)
    before = [f for t, f in zip(out["t_s"], out["freq_hz"]) if t < 5.0]
    assert before and all(f == pytest.approx(60.0) for f in before)
    assert out["stats"]["nadir_hz"] < 60.0


def test_frequency_response_deeper_loss_lower_nadir():
    small = lab.frequency_response(gen_loss_kw=25.0, horizon_s=20.0)["stats"]["nadir_hz"]
    large = lab.frequency_response(gen_loss_kw=100.0, horizon_s=20.0)["stats"]["nadir_hz"]
    assert large < small < 60.0


def test_frequency_response_smr_reduces_rocof():
    plain = lab.frequency_response(gen_loss_kw=100.0, horizon_s=20.0)["stats"]
    smr = lab.frequency_response(gen_loss_kw=100.0, smr_kw=500.0, horizon_s=20.0)["stats"]
    assert smr["rocof_hz_s"] < plain["rocof_hz_s"]


def test_frequency_response_deterministic():
    a = lab.frequency_response(gen_loss_kw=100.0, horizon_s=15.0)
    assert a == lab.frequency_response(gen_loss_kw=100.0, horizon_s=15.0)


@pytest.mark.parametrize("call", [
    lambda: lab.secret_fraction("nope", 0.03),
    lambda: lab.abort_qber("nope"),
    lambda: lab.protocol_comparison(qber=0.03, protocols_=["bb84", "nope"]),
])
def test_unknown_protocol_name_raises_listing_valid_names(call):
    with pytest.raises(ValueError) as exc:
        call()
    message = str(exc.value)
    assert "nope" in message
    names = sorted(lab.protocols())
    assert ", ".join(names) in message


def test_protocol_names_accepted_in_existing_forms():
    assert lab.abort_qber(" BB84 ") == lab.abort_qber("bb84")
    assert lab.abort_qber(None) == lab.abort_qber("bb84")
    from quam.quantum.qkd_protocols import QKDProtocol
    assert lab.secret_fraction(QKDProtocol.B92, 0.03) == lab.secret_fraction("b92", 0.03)


@pytest.mark.parametrize("step", [0.0, -1.0])
def test_run_chain_rejects_non_positive_step(step):
    with pytest.raises(ValueError, match="step_s must be positive"):
        lab.run_chain([Ramp()], horizon_s=3.0, step_s=step)


@pytest.mark.parametrize("dt", [0.0, -0.5])
def test_frequency_response_rejects_non_positive_step(dt):
    with pytest.raises(ValueError, match="dt_s must be positive"):
        lab.frequency_response(horizon_s=5.0, dt_s=dt)
