import quam
from quam.core.interfaces import Provider


class DispatchProbe(Provider):
    """Copy the per-microgrid dispatch that the power layer wrote this tick."""
    name = "dispatch_probe"

    def setup(self, scenario, rng):
        self.rows = []

    def step(self, world):
        self.rows.append((world.clock.t_s, dict(world.grid.served_kw),
                          dict(world.grid.shed_kw), dict(world.grid.shed_critical_kw)))


probe = DispatchProbe()
(quam.Scenario(seed=7, horizon_s=3)
 .with_power("analytic", n_microgrids=3, base_load_kw=800, critical_load_kw=240)
 .with_provider(probe, after="power").run())

t_s, served, shed, shed_critical = probe.rows[0]
print(f"t={t_s:.0f} s")
for mg in sorted(served):
    print(f"  {mg}: served {served[mg]:7.2f} kW  shed {shed[mg]:7.2f} kW  "
          f"critical shed {shed_critical.get(mg, 0.0):6.2f} kW")
