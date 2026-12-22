"""Communications checks, including an honest test of the analytic queue surrogate."""
from __future__ import annotations

import math
import random
import inspect
from time import perf_counter

from quam.comms.qos import QosParams, queue_delay_ms
from quam.proto.message_classes import MESSAGE_CLASSES


def _row(id, feature, method, reference, citation, expected, tolerance, measured, verdict, notes, runtime):
    return dict(id=id, module="comms", feature=feature, method=method, reference=reference,
                citation=citation, expected=expected, tolerance=tolerance, measured=measured,
                verdict=verdict, seed=2027, runtime_s=round(runtime, 6), notes=notes)


def queue_formula(quick=False):
    start = perf_counter()
    rng = random.Random(2027)
    params = QosParams(congestion_enabled=True)
    mu = 1000.0
    serial_ms = 1000 / mu
    n = 500 if quick else 3000
    replications = 30
    data = []
    for rho in [i/10 for i in range(1, 10)]:
        # Independent Poisson arrival windows give 30 observed utilization
        # estimates. QuAM receives only utilization, not the arrival stream.
        observed = []
        samples = []
        for _ in range(replications):
            arrivals = [rng.expovariate(mu*rho) for _ in range(n)]
            offered = n / sum(arrivals) / mu
            observed.append(offered)
            samples.append(serial_ms + queue_delay_ms(serial_ms, offered, params))
        mean = sum(samples)/replications
        variance = sum((x-mean)**2 for x in samples)/(replications-1)
        halfwidth = 2.04523*math.sqrt(variance/replications)
        expected = serial_ms/(1-rho)
        data.append(dict(rho=rho, mean_offered_rho=sum(observed)/replications,
                         arrivals_per_replication=n, replications=replications,
                         mean_sojourn_ms=mean,
                         ci95_ms=[mean-halfwidth, mean+halfwidth], mm1_ms=expected,
                         relative_error=abs(mean-expected)/expected))
    ok = all(x["ci95_ms"][0] <= x["mm1_ms"] <= x["ci95_ms"][1] or
             x["relative_error"] <= .05 for x in data)
    return _row("V-C1", "Analytic queue formula consistency", "Poisson offered-load windows; QuAM analytic queue delay",
                "M/M/1 mean sojourn 1/(mu-lambda)", "Kleinrock, Queueing Systems Vol. 1 (1975), "
                "M/M/1 stationary mean sojourn; standard birth-death derivation.",
                "1/(mu-lambda), mu=1000/s", "analytic inside 95% CI or within 5%",
                data, "PASS" if ok else "FAIL", "The CI is across 30 independent Poisson arrival "
                "windows, not individual packet waits. This checks formula consistency. QuAM is a deterministic capped "
                "M/M/1-style formula, not an event queue.", perf_counter()-start)


def queue(quick=False):
    """Independent M/M/1 event simulation with discarded warmup and replicate CIs."""
    start = perf_counter()
    rng = random.Random(2027)
    replications = 30
    warmup = 1000
    # Six thousand observed packets per replicate keep 0.9-load Monte Carlo
    # noise small enough for a 5% alternative even in quick mode.
    observed = 6000
    data = []
    for rho in (i / 10 for i in range(1, 10)):
        means = []
        for _ in range(replications):
            arrival = departure = total_wait = 0.0
            for i in range(warmup + observed):
                arrival += rng.expovariate(1000.0 * rho)
                departure = max(arrival, departure) + rng.expovariate(1000.0)
                if i >= warmup:
                    total_wait += (departure - arrival) * 1000.0
            means.append(total_wait / observed)
        mean = sum(means) / replications
        var = sum((x - mean) ** 2 for x in means) / (replications - 1)
        halfwidth = 2.04523 * math.sqrt(var / replications)
        expected = 1.0 / (1.0 - rho)
        data.append(dict(rho=rho, warmup_discarded=warmup,
                         packets_per_replication=observed, replications=replications,
                         mean_sojourn_ms=mean, ci95_ms=[mean-halfwidth, mean+halfwidth],
                         mm1_ms=expected, relative_error=abs(mean-expected)/expected))
    ok = all(x["ci95_ms"][0] <= x["mm1_ms"] <= x["ci95_ms"][1] or
             x["relative_error"] <= .05 for x in data)
    return _row("V-C1E", "M/M/1 event-simulation sojourn", "Independent exponential arrivals and service; "
                "discard warmup; 95% t intervals across replications",
                "M/M/1 stationary mean sojourn 1/(mu-lambda)",
                "Kleinrock, Queueing Systems Vol. 1 (1975), M/M/1 stationary mean sojourn.",
                "1/(mu-lambda), mu=1000/s", "analytic inside 95% CI or within 5%",
                data, "PASS" if ok else "FAIL", "Replicate means provide the CI; no QuAM queue formula "
                "is used in this event simulation.", perf_counter()-start)


def classes(quick=False):
    start = perf_counter()
    values = {k.value: dict(budget_ms=v.max_latency_ms, protocol=v.protocol,
                            tier=v.tier.value, notes=v.notes) for k, v in MESSAGE_CLASSES.items()}
    # IEC-104 is constructed directly by the Industroyer provider, outside
    # MESSAGE_CLASSES. Expose those concrete command deadlines in this row.
    from quam.threats.industroyer import IndustroyerThreatProvider
    import quam.threats.industroyer as ind
    import re
    source = inspect.getsource(ind.IndustroyerThreatProvider._step_iec104)
    select = re.search(r'"industroyer_iec104_select".*?deadline_ms=(\d+)', source, re.S)
    operate = re.search(r'"industroyer_iec104_operate".*?deadline_ms=(\d+)', source, re.S)
    values["IEC104_Industroyer"] = dict(select_deadline_ms=int(select.group(1)) if select else None,
                                         operate_deadline_ms=int(operate.group(1)) if operate else None,
                                         notes="Threat fixture deadlines, not IEC 60870-5-104 standard classes")
    return _row("V-C2", "Per-class latency budgets", "Read configured message-class budgets",
                "IEC 61850-5 transfer-time classes; IEEE 2030.5 utility timing guidance",
                "IEC 61850-5 transfer-time classes, Table 1; direct standard table and "
                "IEEE 2030.5 timing guidance unavailable offline.",
                "reference UNVERIFIED", "published class-specific budgets", values,
                "reference UNVERIFIED", "GOOSE 3 ms resembles IEC 61850 Type 1A. "
                "IEC-104, DNP3 and IEEE 2030.5 60 s budgets are simulator assumptions; "
                "no published class correspondence was confirmed offline.", perf_counter()-start)


def run(quick=False):
    return [queue_formula(quick), queue(quick), classes(quick)]
