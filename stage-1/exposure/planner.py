"""Choosing a day's upgrades.

The constraints are the specification's (section 1, rules 3 and 4): only deployments whose
windows include the day, only packages they run, only to a released newer version, at most
`slots` upgrades and one per deployment and package, and no unused slot while an upgrade
could still close an open exposure.

Within those constraints the planner minimises the loss (section 11). For each deployment and
package with open exposures it picks the released version that leaves the least weight
behind, counting the exposures that version would open, and values the candidate by the weight
it removes over a horizon of days: an exposure's weight steps up five-fold the day after its
fix-by day and ten-fold once its advisory is exploited, and an advisory that is not yet
exploited carries its likelihood as the chance that it will be. The best candidates fill the
slots. Slots that nothing could close are not wasted: they bring packages up to the newest
release, where that opens no exposure, so that fewer exposures open later.
"""
import bisect
import math
from dataclasses import dataclass

from . import rules


@dataclass(frozen=True)
class Tuning:
    """Knobs of the planner; the defaults are the ones the service runs with."""
    horizon: int = 12               # days of weight a closed exposure is valued by
    exploit_scale: float = 1.0      # share of an advisory's likelihood counted as the chance
                                    # of its being exploited; 0 counts only known exploits
    exploit_days: float = 10.0      # mean days from publication to exploitation, when it is
    urgency: float = 0.1            # extra value of acting today per day to the next window
    prefer_newest: bool = True      # among equal outcomes, move to the newest version
    spare: bool = True              # use slots nothing closes to bring packages up to date


class Candidate:  # pylint: disable=too-few-public-methods
    """The best upgrade of one package on one deployment."""
    __slots__ = ("deployment_id", "package", "version", "benefit")

    def __init__(self, deployment_id, package, version, benefit):
        self.deployment_id = deployment_id
        self.package = package
        self.version = version
        self.benefit = benefit


class Planner:
    """Chooses upgrades with a `Tuning`."""

    def __init__(self, tuning: Tuning = Tuning()):
        self.tuning = tuning
        self._sums = {}

    def plan(self, state, day: int, slots: int) -> list:
        """The day's upgrades as `{deployment_id, package, version}` dicts, sorted."""
        if slots <= 0:
            return []
        self._sums = {}
        candidates = self._candidates(state, day)
        candidates.sort(key=lambda c: (-c.benefit, c.deployment_id, c.package))
        chosen = candidates[:slots]
        if self.tuning.spare and len(chosen) < slots:
            taken = {(c.deployment_id, c.package) for c in chosen}
            chosen += self._spare(state, day, taken, slots - len(chosen))
        chosen.sort(key=lambda c: (c.deployment_id, c.package))
        return [{"deployment_id": c.deployment_id, "package": c.package,
                 "version": rules.format_version(c.version)} for c in chosen]

    @staticmethod
    def _spare(state, day, taken, room) -> list:
        """Upgrades to the newest release that open no exposure, for slots nothing closes."""
        found = []
        weekday = day % 7
        for deployment_id in state.deployment_ids:
            deployment = state.deployments[deployment_id]
            if weekday not in deployment.window_set:
                continue
            for package, running in deployment.packages.items():
                versions = state.releases[package]
                newest = versions[-1]
                if (deployment_id, package) in taken or newest <= running \
                        or not state.cover(package, newest) <= state.cover(package, running):
                    continue
                behind = len(versions) - bisect.bisect_right(versions, running)
                found.append(Candidate(deployment_id, package, newest,
                                       deployment.criticality * behind))
        found.sort(key=lambda c: (-c.benefit, c.deployment_id, c.package))
        return found[:room]

    def _candidates(self, state, day: int) -> list:
        found = []
        weekday = day % 7
        for deployment_id in state.deployment_ids:
            deployment = state.deployments[deployment_id]
            exposures = state.exposures[deployment_id]
            if weekday not in deployment.window_set or not exposures:
                continue
            urgency = 1.0 + self.tuning.urgency * (deployment.next_window_gap(day) - 1)
            by_package = {}
            for advisory_id, exposure in exposures.items():
                package = state.advisories[advisory_id].package
                by_package.setdefault(package, []).append((advisory_id, exposure))
            for package, open_here in by_package.items():
                best = self._best_version(state, deployment, package, open_here, day)
                if best is not None:
                    found.append(Candidate(deployment_id, package, best[0], best[1] * urgency))
        return found

    def _best_version(self, state, deployment, package, open_here, day):
        """`(version, benefit)` of the best released version newer than the one running that
        closes at least one of the open exposures, or None."""
        versions = state.releases.get(package, [])
        newer = versions[bisect.bisect_right(versions, deployment.packages[package]):]
        if not newer:
            return None
        held = {advisory_id for advisory_id, _ in open_here}
        value = {advisory_id: self._carried(state.advisories[advisory_id], deployment,
                                            exposure.fix_by, day)
                 for advisory_id, exposure in open_here}
        best = None
        for version in (reversed(newer) if self.tuning.prefer_newest else newer):
            remaining = state.cover(package, version)
            if held <= remaining:
                continue
            gain = sum(v for a, v in value.items() if a not in remaining)
            cost = 0.0
            for advisory_id in remaining - held:
                advisory = state.advisories[advisory_id]
                cost += self._carried(advisory, deployment,
                                      rules.fix_by(day + 1, advisory.severity), day)
            benefit = gain - cost
            if best is None or benefit > best[1]:
                best = (version, benefit)
        return best

    def _carried(self, advisory, deployment, fix_by, day):
        """The weight an exposure carries over the horizon if it stays open."""
        horizon = self.tuning.horizon
        sums = self._expected_exploit_sums(advisory, day)
        late_from = min(horizon, max(0, fix_by - day + 1))
        total = sums[late_from] + rules.OVERDUE_FACTOR * (sums[horizon] - sums[late_from])
        return deployment.criticality * advisory.severity * total

    def _expected_exploit_sums(self, advisory, day):
        """Running sums over the horizon of the expected exploited factor on each day."""
        sums = self._sums.get(advisory.advisory_id)
        if sums is not None:
            return sums
        extra = rules.EXPLOITED_FACTOR - 1
        sums, total = [0.0], 0.0
        likelihood = advisory.likelihood / 1000.0 * self.tuning.exploit_scale
        age = day - advisory.published_day
        for ahead in range(self.tuning.horizon):
            if advisory.exploited_day is not None:
                factor = float(rules.EXPLOITED_FACTOR)
            elif likelihood > 0 and self.tuning.exploit_days > 0:
                now = 1.0 - math.exp(-age / self.tuning.exploit_days)
                then = 1.0 - math.exp(-(age + ahead) / self.tuning.exploit_days)
                factor = 1.0 + extra * likelihood * (then - now) / (1.0 - likelihood * now)
            else:
                factor = 1.0
            total += factor
            sums.append(total)
        self._sums[advisory.advisory_id] = sums
        return sums
