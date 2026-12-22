# requires: pandapower
import quam

base = (quam.Scenario(name="forgery", seed=7, horizon_s=8, n_microgrids=3)
        .with_power("solver")
        .with_attack("spoof", controller="mg1", victim="mg2", start_s=1, rate_per_s=1,
                     key_compromise="all_long_term", forced_shed_frac=0.3))

# Classical controls first. The forger impersonates mg1, so mg1 is a permitted source.
classical = base.with_defense("sl4", allowed_sources=["mg1"])
# Then the quantum primitives: QDS signs commands with QKD key, QMA does the same for measurements.
augmented = classical.with_defense("qds").with_defense("qma")

for label, scenario in (("sl4 only", classical), ("sl4 + qds + qma", augmented)):
    result = scenario.run()
    print(f"{label:<16} false_allow_rate={result.false_allow_rate:.2f}  EENS={result.eens_kwh:.4f} kWh")
