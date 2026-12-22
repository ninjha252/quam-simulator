"""SeQUeNCe live co-simulation quantum-link provider.

:class:`SequenceQuantumLinkProvider` conforms to the EXACT existing
:class:`~quam.core.interfaces.QuantumLinkProvider` contract (writes
``world.quantum.link_qber`` / ``link_key_rate_bps`` / ``link_fidelity``), but
gets those numbers from a **live, physically-simulated quantum network**
(the real `SeQUeNCe <https://github.com/sequence-toolbox/SeQUeNCe>`_ simulator)
running in a long-lived subprocess (``sequence_worker/worker.py``) inside a
dedicated Python 3.12+ venv, instead of the closed-form analytic model. Every
link is BB84 except one optional, named link which may instead be an
entanglement-swap/repeater link (``quantum_entangle_link`` param).

Design notes: BB84 sizing, IPC
schema, RNG-determinism patch, topology, ZOH/cold-start semantics, the
honestly-caveated ``perturb_link_qber`` proxy) and
the entanglement-swap
topology, the BBM92 output mapping in :meth:`_step_sequence` below, the
``raw_fidelity`` perturbation-proxy analogue, sizing) -- both researched and
verified empirically before being built, not reinvented here.

Graceful degradation (mirrors ``SolverPowerProvider`` exactly, see
``quam/power/solver.py``)
-------------------------------------------------------------------------
The dedicated venv + worker subprocess are spawned **lazily inside**
:meth:`setup`. ANY failure -- missing venv, spawn failure, a handshake that
doesn't respond within a bounded timeout -- transparently **delegates every
call to a composed** :class:`~quam.quantum.provider.AnalyticQuantumLinkProvider`,
re-seeded via ``derive_rng(scenario.seed, self.name)`` so fallback results stay
reproducible. ``self.backend`` is ``"sequence"`` or ``"analytic"`` after
``setup`` for introspection (:meth:`describe`). The analytic provider remains
the default backend; this one is opt-in (``quantum_backend="sequence"``).

A worker crash / non-response **mid-run** is treated identically to a setup
failure: NOT a zero-order hold (a dead worker must not
be silently painted over with stale-forever values) -- the provider falls back
to the analytic backend for the remainder of the run.
"""
from __future__ import annotations

import json
import os
import queue
import random
import subprocess
import threading
from typing import Any, Dict, List, Optional

from quam.core.interfaces import QuantumLinkProvider, WorldState

from .analytic import (
    NoiseModel,
    QKDLinkParameters,
    clamp,
    fidelity_from_qber,
    fidelity_to_qber,
    qber_to_fidelity,
    secret_fraction_bb84,
)
from .provider import AnalyticQuantumLinkProvider

# -- Defaults (cited) ----
_DEFAULT_DISTANCE_KM = 10.0                     # matches AnalyticQuantumLinkProvider
# SMF-28 @ 1550 nm -- the SAME cited constant the analytic backend uses
# (QKDLinkParameters.fiber_loss_db_per_km), reused (not re-derived) so both
# backends' physical assumptions stay directly comparable.
_FIBER_LOSS_DB_PER_KM = QKDLinkParameters().fiber_loss_db_per_km
# SeQUeNCe's own example convention (bb84_logging.py), NOT independently
# re-derived like the attenuation above -- a reasonable low-noise-fiber
# placeholder, honestly flagged as such.
_DEFAULT_POLARIZATION_FIDELITY = 0.97
# Measured sizing: ~10-11 completed 256-bit keys/tick/link, ~0.4-0.44 s
# wall-clock per 1 s tick for a 2-link chain -- inside a 1 s orchestrator budget.
_DEFAULT_FREQUENCY_HZ = 100_000.0
_DEFAULT_MEAN_PHOTON_NUM = 0.1
_DEFAULT_KEY_LENGTH_BITS = 256
_DEFAULT_BASE_QBER = 0.01                       # matches AnalyticQuantumLinkProvider
# Matches ExhaustConfig.qber_cap's own default (quam/threats/attacks.py) so the
# translated perturbation proxy (below) respects the same cap the analytic
# path's KeyExhaustionAttack coupling already uses.
_DEFAULT_QBER_CAP = 0.30

# -- Entanglement-link defaults (MUST match worker.py's
# own _DEFAULT_MEMORY_FIDELITY -- kept as a separate literal here, not an
# import, because the worker runs in a different Python interpreter/venv). --
# SeQUeNCe's own MemoryArray default (0.85) makes a single-swap link
# mathematically incapable of ever producing secret key (implied QBER 23.5%,
# more than double the 11% BB84/BBM92 abort threshold).
# 0.98 clears the threshold with comfortable margin -- a chosen, documented,
# honestly-caveated default, analogous to _DEFAULT_POLARIZATION_FIDELITY above.
_DEFAULT_ENTANGLE_MEMORY_FIDELITY = 0.98
_DEFAULT_ENTANGLE_FREQUENCY_HZ = 1e6            # not the bottleneck
# BBM92 sifting factor: both ends independently choose
# a random Pauli measurement basis per pair, agreeing ~half the time --
# the SAME 50% sifting factor implicit in BB84's own key-rate accounting.
_BBM92_SIFTING_FACTOR = 0.5

# Operational safety bounds (NOT physical constants) -- generously above the
# measured worst case (~1 s/tick for a several-link chain) so a genuinely
# wedged worker is caught rather than hanging the whole scenario (AT-4).
_HANDSHAKE_TIMEOUT_S = 10.0
_STEP_TIMEOUT_S = 30.0
_SHUTDOWN_TIMEOUT_S = 5.0


def _venv_python_path() -> str:
    # Opt-in override (e.g. a git worktree that has no env of its own); unset = unchanged.
    override = os.environ.get("QUAM_SEQUENCE_VENV")
    if override:
        return os.path.join(override, "bin", "python")
    worker_dir = os.path.join(os.path.dirname(__file__), "sequence_worker")
    return os.path.join(worker_dir, "env", "bin", "python")


def _worker_script_path() -> str:
    worker_dir = os.path.join(os.path.dirname(__file__), "sequence_worker")
    return os.path.join(worker_dir, "worker.py")


def _drain_stderr(proc: subprocess.Popen, sink: List[str]) -> None:
    """Mandatory stderr-drain thread.

    Omitting this deadlocks: a chatty worker blocks writing to a full,
    undrained stderr pipe, which in turn blocks its stdout write -- verified
    by deliberate reproduction during the design pass. Started immediately
    after ``Popen`` returns, before the first request is sent.
    """
    try:
        for line in proc.stderr:
            sink.append(line.rstrip("\n"))
            if len(sink) > 500:
                del sink[:250]   # bounded; keep only recent lines for diagnostics
    except Exception:
        pass


def _pump_stdout(proc: subprocess.Popen, q: "queue.Queue[Optional[str]]") -> None:
    """Persistent reader thread: pushes each stdout line onto ``q``.

    Pushes ``None`` on EOF (worker exited) so callers using a bounded
    ``q.get(timeout=...)`` can distinguish "hung" (timeout) from "dead" (None).
    """
    try:
        for line in proc.stdout:
            q.put(line)
    except Exception:
        pass
    q.put(None)


class SequenceQuantumLinkProvider(QuantumLinkProvider):
    """SeQUeNCe-backed BB84 (+ optional entanglement-swap) substrate behind
    the :class:`QuantumLinkProvider` seam.

    Reads the same distance/QBER/noise-model knobs as
    :class:`~quam.quantum.provider.AnalyticQuantumLinkProvider` (so the two
    backends are directly comparable), plus:

        quantum_qber_cap      float          cap for the perturb_link_qber proxy (0.30)
        quantum_entangle_link Optional[str]  one existing "mg{i}-mg{i+1}" link to
                                              upgrade to an entanglement-swap/repeater
                                              link instead of BB84 (
                                              default None -- byte-identical to BB84-only
                                              when absent)

    Falls back to :class:`AnalyticQuantumLinkProvider` if the dedicated venv /
    worker is unavailable, fails to spawn, or doesn't complete the setup
    handshake within a bounded timeout.
    """

    name = "quantum"

    def __init__(self) -> None:
        self.backend: str = "analytic"
        self._fallback: Optional[AnalyticQuantumLinkProvider] = None
        self._fallback_reason: str = "n/a"
        self._scenario_ref = None

        self.links: List[str] = []
        self.entangle_links: List[str] = []
        # One existing link
        # to build as a 3-node GHZ-fusion topology instead of BB84/swap.
        # Opt-in, empty by default -> byte-identical to the BB84/swap build (no change
        # to the CORE setup/step handshake shape, only new OPTIONAL fields).
        self.ghz_links: List[str] = []
        # One existing link to build as
        # a 4-party (3-memory-hub) GHZ-fusion topology instead of the N=3
        # 2-memory-hub shape above. Opt-in, empty by default -> byte-identical
        # to every prior stage (mirrors ghz_links' own tolerant convention).
        self.ghz4_links: List[str] = []
        # Pluggable real QKD protocols:
        # one existing link to run a QuAM-owned generic prepare-and-
        # measure protocol (e.g. B92) INSTEAD OF stock BB84. Opt-in, empty by
        # default -> byte-identical BB84-only path. A pm link stays in
        # ``self.links`` and reports link_qber/link_key_rate_bps through the
        # SAME per-link loop as BB84 (no wire-response change).
        self.pm_links: List[str] = []
        self.pm_protocols: Dict[str, Any] = {}
        # E2 (opt-in, absent-by-default -> the legacy oracle QBER path).
        self.pm_error_estimation: Dict[str, Any] = {}
        self._ghz_stats: Dict[str, Dict[str, Any]] = {}
        self.noise_model: NoiseModel = NoiseModel.DEPOLARIZING
        self._cold_start_qber: float = _DEFAULT_BASE_QBER
        self._qber_cap: float = _DEFAULT_QBER_CAP

        self._proc: Optional[subprocess.Popen] = None
        self._stdout_q: "queue.Queue[Optional[str]]" = queue.Queue()
        self._stderr_lines: List[str] = []
        self._stdout_thread: Optional[threading.Thread] = None
        self._stderr_thread: Optional[threading.Thread] = None

        # Perturbation-proxy state:
        # what WE last published per link, used to detect an external
        # (threat-provider) dict mutation since our own last write,
        # translated into a live polarization_fidelity (BB84 links) or
        # raw_fidelity (the entanglement link) override for the worker's
        # NEXT step call.
        self._last_qber_published: Dict[str, float] = {}
        # Entanglement-link ZOH must hold what WE last published, NOT re-read
        # ``world.quantum.link_fidelity`` — the threat provider legitimately
        # refreshes that dict entry when it perturbs link_qber (same-tick
        # coherence), so a dict read-back would
        # hold a perturbed fidelity against our own un-perturbed held QBER.
        self._last_fidelity_published: Dict[str, float] = {}
        # Cumulative swap count last seen per entanglement link (to detect
        # "new swap(s) THIS tick" vs ZOH).
        self._entangle_swaps_published: Dict[str, int] = {}
        # Opt-in per-link quantum-channel attacks forwarded as
        # worker perturbations -- a NAMED physical Kraus mechanism (`noise`) or an
        # intercept-resend eavesdropper (`eavesdropper`). Empty by default, so a
        # scenario that sets neither is byte-identical to the pre-M2 wire.
        self._channel_noise_attack: Dict[str, Any] = {}
        self._channel_eavesdropper: Dict[str, Any] = {}
        self._attack_start_s: float = 0.0
        self._attack_end_s: float = 1e18

    # ------------------------------------------------------------------ #
    # Provider interface
    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        self._scenario_ref = scenario
        params = dict(getattr(scenario, "params", {}) or {})

        n = max(2, int(getattr(scenario, "n_microgrids", 3)))
        self.links = [f"mg{i}-mg{i + 1}" for i in range(n - 1)]
        # I2: the architecture-following QKD link set is analytic-path only. Fail loudly
        # rather than silently keying the chain while the defense keys a ring or star.
        from quam.net.qtopology import resolve_qkd_links
        if resolve_qkd_links(params, n) is not None:
            raise RuntimeError("qkd_topology / qkd_links are supported on the analytic "
                               "quantum backend only; the SeQUeNCe substrate keys the chain")

        # opt-in, absent by
        # default (empty list -> byte-identical to BB84-only). Must
        # name an EXISTING link; silently ignored if it doesn't (mirrors
        # the analytic provider's own tolerant-unknown-param convention).
        entangle_param = params.get("quantum_entangle_link")
        if entangle_param and str(entangle_param) in self.links:
            self.entangle_links = [str(entangle_param)]
        else:
            self.entangle_links = []

        # opt-in, absent by
        # default, must name an EXISTING link (silently ignored otherwise,
        # mirroring quantum_entangle_link's own tolerant convention).
        ghz_param = params.get("quantum_ghz_link")
        if ghz_param and str(ghz_param) in self.links:
            self.ghz_links = [str(ghz_param)]
        else:
            self.ghz_links = []

        # Opt-in, absent by default, must name an EXISTING
        # link NOT already claimed by ``quantum_ghz_link`` (silently ignored
        # otherwise -- mirrors quantum_ghz_link's own tolerant convention).
        ghz4_param = params.get("quantum_ghz4_link")
        if ghz4_param and str(ghz4_param) in self.links and str(ghz4_param) not in self.ghz_links:
            self.ghz4_links = [str(ghz4_param)]
        else:
            self.ghz4_links = []
        self._ghz_stats = {}

        # Opt-in, absent by
        # default. Must name an EXISTING link not already claimed by an
        # entangle/ghz/ghz4 topology (silently ignored otherwise -- mirrors
        # quantum_entangle_link's own tolerant-unknown-param convention).
        # ``quantum_pm_protocol`` is:
        # * a full definition dict (declarative built-in OR the C5 "import"
        # escape hatch) -> used verbatim; OR
        # * a bare protocol NAME. A name is resolved through the SINGLE
        # register_protocol seam: if the user registered it with an
        # ``executable`` payload (C5 reconciliation, qkd_protocols
        # .executable_definition), that payload is sent to the worker; else
        # it is a substrate built-in the worker resolves by name
        # (bb84/b92/six_state/sarg04), wrapped as a declarative definition.
        pm_param = params.get("quantum_pm_link")
        claimed = set(self.entangle_links) | set(self.ghz_links) | set(self.ghz4_links)
        if pm_param and str(pm_param) in self.links and str(pm_param) not in claimed:
            pm_link = str(pm_param)
            pm_proto = params.get("quantum_pm_protocol", "b92")
            if isinstance(pm_proto, dict):
                pm_def = dict(pm_proto)
            else:
                name = str(pm_proto)
                try:
                    from quam.quantum.qkd_protocols import executable_definition
                    exec_def = executable_definition(name)
                except Exception:
                    exec_def = None
                pm_def = dict(exec_def) if exec_def else {"kind": "declarative", "name": name}
            self.pm_links = [pm_link]
            self.pm_protocols = {pm_link: pm_def}
        else:
            self.pm_links = []
            self.pm_protocols = {}

        # E2 -- real (non-oracle) error estimation on the pm link. ABSENT =>
        # empty dict => the worker hands ``error_estimation=None`` to the
        # protocol, which keeps the legacy oracle XOR byte-identical. PRESENT
        # (a dict, or True for the defaults) => the protocol sacrifices a
        # public subset and reports what it actually measured.
        _ee = params.get("quantum_pm_error_estimation")
        if _ee and self.pm_links:
            self.pm_error_estimation = {
                self.pm_links[0]: (dict(_ee) if isinstance(_ee, dict) else {})
            }
        else:
            self.pm_error_estimation = {}

        self.noise_model = AnalyticQuantumLinkProvider._resolve_noise_model(
            params.get("quantum_noise_model")
        )
        self._cold_start_qber = float(params.get("quantum_base_qber", _DEFAULT_BASE_QBER))
        self._qber_cap = float(params.get("quantum_qber_cap", _DEFAULT_QBER_CAP))
        distances = self._resolve_distances(params.get("quantum_link_distance_km"))

        # Opt-in, absent-by-default -> byte-identical: per-link
        # channel attacks driven through the substrate. ``quantum_channel_noise``
        # maps a link to a Kraus noise spec ({"per_km": bool, "mechanisms": {...}}),
        # ``quantum_channel_eavesdropper`` to an intercept-resend spec ({"type":
        # "intercept_resend", "probability": p, "bases": <sel>}); each may carry
        # ``start_s``/``end_s`` (default the scenario window) to gate the attack.
        self._channel_noise_attack = dict(params.get("quantum_channel_noise") or {})
        self._channel_eavesdropper = dict(params.get("quantum_channel_eavesdropper") or {})
        self._attack_start_s = float(params.get("attack_start_s", 0.0))
        self._attack_end_s = float(params.get("attack_end_s", 1e18))

        # NOTE (RNG parity, mirrors SolverPowerProvider): this getrandbits()
        # consumes the provided `rng` stream. Fallback reproducibility depends
        # on _activate_fallback re-deriving the delegate's own RNG via
        # derive_rng(seed, name) rather than reusing this stream.
        seed_int = rng.getrandbits(32)

        # Detector hardware (same setting as the analytic provider). Ideal sends nothing, so the
        # worker keeps its pinned defaults (efficiency 0.8, dark count 10 Hz) byte-identically.
        from .analytic import resolve_hardware
        _hw = resolve_hardware(params.get("quantum_hardware"), params)
        self._hw_msg = {}
        if _hw.detector_efficiency is not None:
            self._hw_msg["detector_efficiency"] = float(_hw.detector_efficiency)
        if _hw.dark_count_yield:
            self._hw_msg["dark_count_hz"] = float(_hw.dark_count_yield) * _DEFAULT_FREQUENCY_HZ
        if _hw.fiber_loss_db_per_km is not None:
            self._hw_msg["attenuation_db_per_km"] = float(_hw.fiber_loss_db_per_km)
        if _hw.e_detector is not None:
            # e_det (optical misalignment / detector error) rides the only error parameter the worker
            # has: QuantumChannel.polarization_fidelity, through the same Werner inverse as the attack proxy.
            self._hw_msg["polarization_fidelity"] = float(qber_to_fidelity(_hw.e_detector))

        self._last_qber_published = {}
        self._last_fidelity_published = {}
        self._entangle_swaps_published = {}

        try:
            self._spawn_and_handshake(scenario, seed_int, distances)
            self.backend = "sequence"
            self._fallback = None
        except Exception as exc:  # noqa: BLE001
            self._teardown_process()
            # FAIL-LOUD (the single highest-severity
            # risk in the design): when the user explicitly requested an
            # EXECUTABLE QKD protocol on a pm_link, the analytic backend has NO
            # equivalent for it (a custom protocol has no analytic curve; even a
            # built-in executable protocol was asked to RUN, not be modelled), so
            # silently substituting the analytic curve would report plausible
            # numbers for a DIFFERENT thing than the user asked to run. Refuse.
            # (pm_links is empty for every non-pm scenario, so the graceful
            # missing-venv -> analytic fallback for BB84 etc. is unchanged.)
            if self.pm_links:
                raise RuntimeError(
                    f"executable QKD protocol requested on pm_links={self.pm_links} "
                    f"(pm_protocols={self.pm_protocols}) but the SeQUeNCe substrate "
                    f"could not run it: {exc!r}. Refusing to fall back to the analytic "
                    f"curve -- a requested executable protocol has no analytic "
                    f"equivalent. Fix the protocol "
                    f"definition / venv, or drop quantum_pm_link to use the analytic "
                    f"backend deliberately."
                ) from exc
            self._activate_fallback(scenario, rng, reason=repr(exc))

    def _spawn_and_handshake(self, scenario, seed_int: int, distances: Dict[str, float]) -> None:
        venv_python = _venv_python_path()
        worker_script = _worker_script_path()
        if not os.path.exists(venv_python):
            raise FileNotFoundError(f"sequence_worker venv not found: {venv_python}")

        proc = subprocess.Popen(
            [venv_python, "-u", worker_script],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1,
        )
        self._proc = proc
        self._stdout_q = queue.Queue()
        self._stderr_lines = []
        self._stdout_thread = threading.Thread(
            target=_pump_stdout, args=(proc, self._stdout_q), daemon=True
        )
        self._stderr_thread = threading.Thread(
            target=_drain_stderr, args=(proc, self._stderr_lines), daemon=True
        )
        # Both drain threads MUST start before the first request.
        self._stdout_thread.start()
        self._stderr_thread.start()

        setup_msg = {
            "cmd": "setup",
            "seed": int(seed_int),
            "links": list(self.links),
            "distance_km": {link: float(distances.get(link, _DEFAULT_DISTANCE_KM)) for link in self.links},
            "attenuation_db_per_km": _FIBER_LOSS_DB_PER_KM,
            "polarization_fidelity": _DEFAULT_POLARIZATION_FIDELITY,
            "frequency_hz": _DEFAULT_FREQUENCY_HZ,
            "mean_photon_num": _DEFAULT_MEAN_PHOTON_NUM,
            "key_length_bits": _DEFAULT_KEY_LENGTH_BITS,
            "step_s": float(getattr(scenario, "step_s", 1.0)),
            # Empty list -> worker builds every link as BB84, exactly
            # the BB84-only shape (the byte-identity guarantee).
            "entangle_links": list(self.entangle_links),
            "memory_fidelity": _DEFAULT_ENTANGLE_MEMORY_FIDELITY,
            "entangle_frequency_hz": _DEFAULT_ENTANGLE_FREQUENCY_HZ,
            # Empty list -> zero GHZ topology built, byte-
            # identical to the BB84/swap build -- mirrors entangle_links' own guarantee.
            "ghz_links": list(self.ghz_links),
            # Empty list -> zero N=4 GHZ topology built,
            # byte-identical to every earlier build.
            "ghz4_links": list(self.ghz4_links),
            # Empty list -> zero pm topology built, worker never
            # even imports pm_protocol -> BB84-only path byte-identical).
            "pm_links": list(self.pm_links),
            "pm_protocols": dict(self.pm_protocols),
            "pm_error_estimation": dict(self.pm_error_estimation),
        }
        setup_msg.update(getattr(self, "_hw_msg", {}))
        proc.stdin.write(json.dumps(setup_msg) + "\n")
        proc.stdin.flush()

        line = self._read_line(timeout=_HANDSHAKE_TIMEOUT_S)
        if line is None:
            raise TimeoutError(
                f"sequence_worker setup handshake did not complete within "
                f"{_HANDSHAKE_TIMEOUT_S}s (or worker exited early); "
                f"stderr_tail={self._stderr_lines[-5:]}"
            )
        resp = json.loads(line)
        if not resp.get("ok", False):
            raise RuntimeError(f"sequence_worker setup failed: {resp.get('error')}")

    def _activate_fallback(self, scenario, rng: random.Random, reason: str) -> None:
        """Compose an :class:`AnalyticQuantumLinkProvider` and delegate to it."""
        self.backend = "analytic"
        self._fallback = AnalyticQuantumLinkProvider()
        from quam.core.rng import derive_rng

        self._fallback.setup(scenario, derive_rng(scenario.seed, self.name))
        self._fallback_reason = reason

    def step(self, world: WorldState) -> None:
        if self.backend != "sequence" or self._proc is None:
            assert self._fallback is not None
            self._fallback.step(world)
            return

        try:
            self._step_sequence(world)
        except Exception as exc:  # noqa: BLE001 - mid-run failure -> fallback
            self._teardown_process()
            # FAIL-LOUD: same reasoning as setup -- a
            # requested executable protocol has no analytic equivalent, so a
            # mid-run substrate death must NOT be silently painted over with
            # analytic numbers for a different protocol. (No pm scenario reaches
            # here in normal operation; this closes the silent-substitution hole.)
            if self.pm_links:
                raise RuntimeError(
                    f"executable QKD protocol on pm_links={self.pm_links} crashed "
                    f"mid-run: {exc!r}. Refusing to fall back to the analytic curve "
                    f"(see the fail-loud rule above)."
                ) from exc
            self._activate_fallback_midrun(world, reason=repr(exc))
            self._fallback.step(world)

    def _step_sequence(self, world: WorldState) -> None:
        t_s = float(world.clock.t_s)
        # Advance the substrate THROUGH this tick's interval (0-indexed t_s is
        # the START of the tick; the worker's Timeline tracks absolute elapsed
        # simulated time), matching the analytic backend's own dt_s=step_s
        # convention for every tick including the first.
        target_t_s = t_s + float(world.clock.step_s)

        perturbations = self._compute_perturbations(world)

        step_msg = {"cmd": "step", "t_s": target_t_s, "perturbations": perturbations}
        self._proc.stdin.write(json.dumps(step_msg) + "\n")
        self._proc.stdin.flush()

        line = self._read_line(timeout=_STEP_TIMEOUT_S)
        if line is None:
            raise TimeoutError(
                f"sequence_worker step did not respond within {_STEP_TIMEOUT_S}s "
                f"(or worker exited); stderr_tail={self._stderr_lines[-5:]}"
            )
        resp = json.loads(line)
        if not resp.get("ok", False):
            raise RuntimeError(f"sequence_worker step failed: {resp.get('error')}")

        raw_qber = resp["link_qber"]
        raw_rate = resp["link_key_rate_bps"]
        for link in self.links:
            if link in self.entangle_links:
                continue   # handled by _apply_entangle_output below
            q = raw_qber.get(link)
            if q is None:
                # Cold start: no key has completed on this link yet.
                qber = self._cold_start_qber
                rate = 0.0
            else:
                qber = float(q)
                rate = float(raw_rate.get(link, 0.0))
            fidelity = fidelity_from_qber(qber, self.noise_model)

            world.quantum.link_qber[link] = qber
            world.quantum.link_key_rate_bps[link] = rate
            world.quantum.link_fidelity[link] = fidelity
            self._last_qber_published[link] = qber

        self._apply_entangle_output(world, resp)
        self._cache_ghz_output(resp)

    def _cache_ghz_output(self, resp: Dict[str, Any]) -> None:
        """Cache the GHZ-fusion worker's latest RAW measured stats.
        Deliberately NOT mapped onto ``world.quantum.link_qber``/etc
        -- a conference key is not a per-link pairwise QKD resource (the SAME
        reasoning QCKA's own design keeps it off ``WorldState`` entirely,
        per the design -- "QKDKeyPool is not exposed there for
        pairwise links either"). Consumers pull via :meth:`get_ghz_stats`,
        mirroring :class:`AnalyticQuantumLinkProvider`'s ``get_pool`` accessor
        pattern for QDS/QSDC-KAK.
        """
        ghz_fid = resp.get("ghz_fidelity") or {}
        ghz_qz = resp.get("ghz_qz") or {}
        ghz_qx = resp.get("ghz_qx") or {}
        ghz_completions = resp.get("ghz_completions_total") or {}
        ghz_rounds = resp.get("ghz_rounds_total") or {}
        # N=4 links report into the worker's SAME response
        # dicts (worker.py merges by link name) -- iterate both lists so
        # get_ghz_stats(link) works identically for either N.
        for link in self.ghz_links + self.ghz4_links:
            self._ghz_stats[link] = {
                "ghz_fidelity": ghz_fid.get(link),
                "ghz_qz": ghz_qz.get(link),
                "ghz_qx": ghz_qx.get(link),
                "ghz_completions_total": int(ghz_completions.get(link, 0) or 0),
                "ghz_rounds_total": int(ghz_rounds.get(link, 0) or 0),
            }

    def get_ghz_stats(self, link: str) -> Optional[Dict[str, Any]]:
        """Latest GHZ-fusion measured stats for ``link``, or
        ``None`` if ``link`` is not configured as a GHZ link, no fusion has
        completed yet, or the backend is not ``"sequence"`` (GHZ generation
        has no analytic-backend equivalent -- confirmed by the prototype:
        it is a genuine SeQUeNCe-substrate capability, not something
        an assumed closed-form model can produce).
        Duck-typed lookup (mirrors ``get_pool``'s optional-collaborator
        contract) -- callers should treat a missing/None result as "no real
        conference key material available this tick", not an error.
        """
        if self.backend != "sequence":
            return None
        return self._ghz_stats.get(link)

    def _apply_entangle_output(self, world: WorldState, resp: Dict[str, Any]) -> None:
        """Map the entanglement link's RAW swap fidelity onto the existing
        link_qber/link_key_rate_bps/link_fidelity contract.

        BBM92 output mapping (cited, not
        invented): the worker reports RAW swapped-pair fidelity only (the
        "worker reports raw, parent converts" division of labor, mirroring
        the BB84 handling) --

          link_fidelity      = the swapped-pair fidelity itself (Memory.fidelity,
                                a real simulated quantity, held via ZOH between
                                completions.
          link_qber           = fidelity_to_qber(link_fidelity) -- the SAME
                                Werner-state conversion the BB84 path cites in the
                                other direction (analytic.py, not reimplemented).
          link_key_rate_bps    = (swaps/s) * 1 bit/swap * 0.5 (BBM92 sifting)
                                * secret_fraction_bb84(link_qber) -- the SAME
                                Shor-Preskill bound BB84 uses, cited as the
                                standard BBM92 accounting (see the
                                Werner-state conversion). HONESTLY one layer more analytically
                                derived than BB84's own key rate, since
                                SeQUeNCe's entanglement-management module has
                                no built-in secret-key-rate concept at all.

        ZOH ("the NORMAL operating mode here, not an edge case"): the
        entanglement link's inter-swap gaps routinely span MULTIPLE ticks at
        realistic sizing, so cold-start/ZOH must be exercised from the very
        first tick, generically per-link (not assuming only BB84-shaped
        links exist) -- the SAME `_cold_start_qber` field the BB84 path uses.
        """
        entangle_fid = resp.get("entangle_link_fidelity") or {}
        entangle_swaps = resp.get("entangle_swaps_total") or {}
        step_s = float(world.clock.step_s) or 1.0

        for link in self.entangle_links:
            raw_fid = entangle_fid.get(link)
            prev_swaps = self._entangle_swaps_published.get(link, 0)
            cur_swaps = int(entangle_swaps.get(link, prev_swaps))
            new_swaps = max(0, cur_swaps - prev_swaps)
            self._entangle_swaps_published[link] = cur_swaps

            if raw_fid is None:
                # Cold start: no swap has EVER completed on this link
                # yet -- may last many ticks at realistic sizing, unlike
                # BB84's "first key within ~0.1s" (mirrors
                # the tolerant-no-op / healthy-default convention exactly).
                qber = self._cold_start_qber
                rate = 0.0
                fidelity = fidelity_from_qber(qber, self.noise_model)
            elif new_swaps <= 0:
                # ZOH: no NEW swap this tick -- hold the last
                # published qber/fidelity exactly; rate holds too (BB84's
                # own distinction: "no reading yet" vs "no NEW reading").
                # Hold OUR OWN last-published fidelity (like qber above), not
                # a ``world.quantum.link_fidelity`` read-back: the threat
                # provider refreshes that entry when it perturbs link_qber,
                # so the dict may legitimately differ from what we published.
                qber = self._last_qber_published.get(link, self._cold_start_qber)
                fidelity = self._last_fidelity_published.get(link)
                if fidelity is None:
                    fidelity = fidelity_from_qber(qber, self.noise_model)
                rate = world.quantum.link_key_rate_bps.get(link, 0.0)
            else:
                fidelity = float(raw_fid)
                qber = fidelity_to_qber(fidelity)
                swap_rate_per_s = new_swaps / step_s
                secret_fraction = secret_fraction_bb84(qber)
                rate = swap_rate_per_s * 1.0 * _BBM92_SIFTING_FACTOR * secret_fraction

            world.quantum.link_qber[link] = qber
            world.quantum.link_key_rate_bps[link] = rate
            world.quantum.link_fidelity[link] = fidelity
            self._last_qber_published[link] = qber
            self._last_fidelity_published[link] = fidelity

    def _compute_perturbations(self, world: WorldState) -> Dict[str, Dict[str, float]]:
        """Translate any externally-applied QBER bump into a live channel param.

        HONESTY NOTE: this maps
        KeyExhaustionAttack's abstract QBER-delta (applied generically to
        `world.quantum.link_qber[link]` by
        AnalyticThreatProvider._perturb_qber, backend-agnostic) onto a real,
        live channel-parameter reduction so the attack remains VISIBLE under
        the SeQUeNCe substrate: `QuantumChannel.polarization_fidelity` for
        BB84 links, or `Memory.raw_fidelity` for the entanglement
        link (chosen over
        EntanglementSwappingA's `degradation`, which has no persistent
        object across rounds, and over `QuantumChannel.attenuation`, which
        changes swap SUCCESS RATE rather than quality, a different
        behavioral shape than this proxy). Both are best-effort PLACEHOLDERs,
        not a physical eavesdropper/intercept-resend model -- that is
        explicitly the job of the quantum defenses (attacks.py's own
        docstring already flags the analytic version as a "stand-in
        for key drain"; this is its counterpart).

        Mechanism: `_perturb_qber` mutates `world.quantum.link_qber[link]`
        in-place, after this provider's own `step()` already ran earlier this
        tick (provider order: quantum -> ... -> threat). So at the TOP of the
        NEXT tick's `step()`, comparing the dict's current value to what THIS
        provider itself last published reveals any externally-applied excess.
        The translated target fidelity is IDENTICAL in shape for both link
        types (`qber_to_fidelity`, the same Werner-state inverse); only the
        JSON key sent to the worker differs, since the two backends mutate
        different live SeQUeNCe objects.
        """
        out: Dict[str, Dict[str, float]] = {}
        for link in self.links:
            last_pub = self._last_qber_published.get(link)
            if last_pub is None:
                continue
            dict_val = world.quantum.link_qber.get(link)
            if dict_val is None:
                continue
            excess = max(0.0, float(dict_val) - last_pub)
            if excess <= 0.0:
                continue
            target_qber = clamp(last_pub + excess, 0.0, self._qber_cap)
            target_fidelity = qber_to_fidelity(target_qber)
            if link in self.entangle_links:
                out[link] = {"raw_fidelity": target_fidelity}
            else:
                out[link] = {"polarization_fidelity": target_fidelity}

        # M2/M3: fold in the opt-in per-link channel attacks (additive; empty by
        # default -> ``out`` unchanged -> byte-identical). Merged AS SEPARATE keys,
        # so they coexist with any polarization_fidelity proxy above; the worker
        # applies each independently.
        t_s = float(world.clock.t_s)

        def _in_window(spec: Dict[str, Any]) -> bool:
            s = float(spec.get("start_s", self._attack_start_s))
            e = float(spec.get("end_s", self._attack_end_s))
            return s <= t_s <= e

        for link, spec in self._channel_noise_attack.items():
            if link not in self.links or link in self.entangle_links or not spec:
                continue
            if not _in_window(spec):
                continue
            out.setdefault(link, {})["noise"] = {
                "per_km": bool(spec.get("per_km", True)),
                "mechanisms": dict(spec.get("mechanisms", {})),
            }
        for link, spec in self._channel_eavesdropper.items():
            if link not in self.links or link in self.entangle_links or not spec:
                continue
            if not _in_window(spec):
                continue
            eve = {k: v for k, v in spec.items() if k not in ("start_s", "end_s")}
            eve.setdefault("type", "intercept_resend")
            out.setdefault(link, {})["eavesdropper"] = eve
        return out

    def _activate_fallback_midrun(self, world: WorldState, reason: str) -> None:
        """Mid-run worker death: NOT a ZOH -- fall back for the remainder."""
        self.backend = "analytic"
        self._fallback = AnalyticQuantumLinkProvider()
        from quam.core.rng import derive_rng

        # scenario isn't in scope here; re-derive from what setup() used, kept
        # on self so a mid-run fallback still reproduces the same delegate RNG
        # a fresh AnalyticQuantumLinkProvider would get for this scenario/name.
        self._fallback.setup(self._scenario_ref, derive_rng(self._scenario_ref.seed, self.name))
        self._fallback_reason = reason

    def teardown(self) -> None:
        if self.backend == "sequence" and self._proc is not None:
            try:
                self._proc.stdin.write(json.dumps({"cmd": "shutdown"}) + "\n")
                self._proc.stdin.flush()
                self._read_line(timeout=_SHUTDOWN_TIMEOUT_S)
            except Exception:
                pass
            self._teardown_process()
        elif self._fallback is not None:
            self._fallback.teardown()

    # ------------------------------------------------------------------ #
    # IPC helpers
    # ------------------------------------------------------------------ #
    def _read_line(self, timeout: float) -> Optional[str]:
        """Bounded-wait read from the persistent stdout-pump queue (AT-4).

        A bare blocking ``readline()`` has no protection against a wedged
        child (its own deadlock reproduction). Returns ``None`` on timeout
        OR on EOF (worker exited) -- callers treat both as "worker is dead".
        """
        try:
            line = self._stdout_q.get(timeout=timeout)
        except queue.Empty:
            return None
        return line

    def _teardown_process(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=_SHUTDOWN_TIMEOUT_S)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        for t in (self._stdout_thread, self._stderr_thread):
            if t is not None:
                t.join(timeout=1.0)

    # -- helpers (mirrors AnalyticQuantumLinkProvider._resolve_distances) ----
    def _resolve_distances(self, value) -> Dict[str, float]:
        if isinstance(value, dict):
            return {str(k): float(v) for k, v in value.items()}
        if value is None:
            return {}
        scalar = float(value)
        return {link: scalar for link in self.links}

    # ------------------------------------------------------------------ #
    # introspection
    # ------------------------------------------------------------------ #
    def describe(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "backend": self.backend, "links": list(self.links),
            "entangle_links": list(self.entangle_links),
            "ghz_links": list(self.ghz_links),
            "ghz4_links": list(self.ghz4_links),
            "pm_links": list(self.pm_links),
            "pm_protocols": dict(self.pm_protocols),
            "pm_error_estimation": dict(self.pm_error_estimation),
        }
        if self.backend != "sequence":
            d["fallback_reason"] = self._fallback_reason
        return d
