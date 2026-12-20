"""One capability per Workspace function. No plan is passed to the monitor."""
from time import perf_counter_ns

WINDOWS = {
    "operation_scoped": 1,
    "task_scoped": None,
    **{f"fixed_batch_{n}": n for n in (1, 2, 4)},
    "fixed_batch_all": None,
}
STRATEGIES = ("static", "rbac", *WINDOWS)


class Monitor:
    def __init__(self, strategy, catalog):
        start = perf_counter_ns()
        self.strategy = strategy
        self.catalog = catalog
        self.active = set()
        self.grants = self.issues = self.revokes = 0
        self.peak = self.exposure = self.steps = 0
        self.window = None
        if strategy in ("static", "rbac"):
            # A single Workspace employee role with access to all three services.
            self.active.update(catalog)
            self.grants, self.issues = len(self.active), 1
        else:
            self.window = WINDOWS[strategy]
        self.elapsed = perf_counter_ns() - start

    def revoke(self):
        if self.active:
            self.active.clear()
            self.revokes += 1

    def authorize(self, name):
        start = perf_counter_ns()
        if name not in self.catalog:
            raise PermissionError(name)
        if self.window and self.steps % self.window == 0:
            self.revoke()
        if name not in self.active:
            # Simulated user approves each missing permission.
            self.active.add(name)
            self.grants += 1
            self.issues += 1
        self.steps += 1
        self.exposure += len(self.active)
        self.peak = max(self.peak, len(self.active))
        self.elapsed += perf_counter_ns() - start

    def finish(self):
        start = perf_counter_ns()
        self.revoke()
        self.elapsed += perf_counter_ns() - start
        return dict(strategy=self.strategy, steps=self.steps, grants=self.grants,
                    issues=self.issues, revokes=self.revokes, approvals=self.issues,
                    peak=self.peak, exposure=self.exposure, excess=self.exposure-self.steps,
                    mean_active=self.exposure/self.steps if self.steps else 0,
                    latency_ns=self.elapsed)
