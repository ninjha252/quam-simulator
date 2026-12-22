import quam

print("registered:", ", ".join(sorted(quam.list_qkd_protocols())))
print()

base = quam.Scenario(name="protocols", seed=7, horizon_s=4)
for key in ("bb84", "six_state", "b92"):
    spec = quam.list_qkd_protocols()[key]
    result = base.with_quantum("analytic", protocol=key).run()
    print(f"{spec['display']:<10} abort_qber={spec['abort_qber']:.3f}  sifting={spec['sifting_efficiency']:.2f}"
          f"  key_rate={result.mean_key_rate_bps:7.1f} bit/s")
