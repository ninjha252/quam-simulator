# requires: pandapower
import quam

# One forged command: mg1 is impersonated and orders mg2 to shed 30% of its load.
# The forger holds every long-term key (classical and post-quantum).
attack = dict(controller="mg1", victim="mg2", start_s=1, rate_per_s=1,
              key_compromise="all_long_term", forced_shed_frac=0.3)

base = (quam.Scenario(name="forgery", seed=7, horizon_s=8, n_microgrids=3)
        .with_power("solver")
        .with_attack("spoof", **attack))

result = base.run()
kpis = result.defense_kpis

print(f"forged commands sent      {kpis['n_attack_action_msgs']}")
print(f"forged commands admitted  {kpis['attack_allowed_count']}")
print(f"false_allow_rate          {result.false_allow_rate:.2f}")
print(f"EENS                      {result.eens_kwh:.4f} kWh")
