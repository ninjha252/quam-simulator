import quam
from quam.quantum.qkd_protocols import ProtocolSpec

# Illustrative numbers for a made-up protocol, not a published one.
quam.register_qkd_protocol(ProtocolSpec(
    key="demo_protocol",
    display="Demo protocol",
    abort_qber=0.08,
    sifting_efficiency=0.40,
    family="illustrative prepare-measure",
    pns_robust=False,
    distance_class="standard",
    citation="illustrative values, not from a paper",
))

print("registered:", "demo_protocol" in quam.list_qkd_protocols())

base = quam.Scenario(name="custom_qkd", seed=7, horizon_s=4)
for key in ("bb84", "demo_protocol"):
    result = base.with_quantum("analytic", protocol=key).run()
    print(f"{key:<14} qber={result.mean_qber:.4f}  key_rate={result.mean_key_rate_bps:7.1f} bit/s")
