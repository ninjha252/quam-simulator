# requires: pandapower
import quam

base = (quam.Scenario(name="forgery", seed=7, horizon_s=8, n_microgrids=3)
        .with_power("solver")
        .with_attack("spoof", controller="mg1", victim="mg2", start_s=1, rate_per_s=1,
                     key_compromise="all_long_term", forced_shed_frac=0.3))

result = base.with_defense("qds").run()
kpis = result.defense_kpis

print(f"forged commands admitted  {kpis['attack_allowed_count']} of {kpis['n_attack_action_msgs']}")
print(f"false_allow_rate          {result.false_allow_rate:.2f}")
print(f"EENS                      {result.eens_kwh:.4f} kWh")
