# requires: pandapower
import quam
from quam.quantum.primitives.qds_math import QDS_POOLS_PER_SIGNATURE, qds_key_bits_required

base = (quam.Scenario(name="forgery", seed=7, horizon_s=8, n_microgrids=3)
        .with_power("solver")
        .with_attack("spoof", controller="mg1", victim="mg2", start_s=1, rate_per_s=1,
                     key_compromise="all_long_term", forced_shed_frac=0.3))
classical = base.with_defense("sl4", allowed_sources=["mg1"])

variants = {
    "undefended": base,
    "pqc": base.with_defense("pqc"),
    "qds": base.with_defense("qds"),
    "augmented": classical.with_defense("qds").with_defense("qma"),
}
# One QDS signature draws key bits from two QKD links.
qds_bits = QDS_POOLS_PER_SIGNATURE * qds_key_bits_required(128)

print(f"{'variant':<11} {'EENS kWh':>9} {'false_allow':>12}  key bits")
for label, scenario in variants.items():
    result = scenario.run()
    if label == "pqc":
        key = f"{result.stats('pqc')['total_established_secret_bits']} (ML-KEM sessions)"
    elif label in ("qds", "augmented"):
        key = f"{qds_bits} per signed command"
    else:
        key = "none"
    print(f"{label:<11} {result.eens_kwh:9.4f} {result.false_allow_rate:12.2f}  {key}")
