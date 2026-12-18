"""Choosing a day's upgrades.

The constraints are the specification's (stage 1, section 1, rules 3 and 4, with stage 2's
slots): only deployments whose windows include the day and that no freeze covers, only
packages they run, only to a released version that is not yanked and is newer than the one
running, one upgrade per deployment and package, and at most `slots` slots, where the upgrades
of one `wren`, `heron` or `crane` package to one version share a slot and every `plain`
upgrade takes its own. No slot stays unused while an upgrade could still close an exposure.

Within those constraints the planner minimises the loss (stage 1, section 11). For each
deployment and package with open exposures it weighs every version that closes something:
the weight it removes over a horizon of days (an exposure's weight steps up five-fold the day
after its fix-by day and ten-fold once its advisory is exploited, and an advisory that is not
yet exploited carries its likelihood as the chance that it will be) less the weight of the
exposures that version would open. A slot is then a choice of one package at one version for
all the deployments it helps, and the slots are filled greedily by what each adds. Upgrades
that share a slot already paid for, or slots that nothing could close, bring packages up to
date wherever that opens no exposure.
"""
import bisect
import heapq
import math
from dataclasses import dataclass

from . import rules
from .state import PLAIN, split_key

EPSILON = 1e-9


@dataclass(frozen=True)
class Tuning:
    """Knobs of the planner; the defaults are the ones the service runs with."""
    horizon: int = 12               # days of weight a closed exposure is valued by
    exploit_scale: float = 1.0      # share of an advisory's likelihood counted as the chance
                                    # of its being exploited; 0 counts only known exploits
    exploit_days: float = 10.0      # mean days from publication to exploitation, when it is
    urgency: float = 0.1            # extra value of acting today per day to the next window
    spare: bool = True              # use slots nothing closes to bring packages up to date


class _Pair:  # pylint: disable=too-few-public-methods
    """A deployment's package that has open exposures some version would close."""
    __slots__ = ("deployment_id", "key", "options")

    def __init__(self, deployment_id, key, options):
        self.deployment_id = deployment_id
        self.key = key
        self.options = options        # version key -> benefit of moving there


class _Group:  # pylint: disable=too-few-public-methods
    """One slot: a package at one version, for the pairs it helps (a `plain` group is one)."""
    __slots__ = ("key", "version", "members")

    def __init__(self, key, version):
        self.key = key
        self.version = version
        self.members = []             # (pair, benefit)


class Planner:
    """Chooses upgrades with a `Tuning`."""

    def __init__(self, tuning: Tuning = Tuning()):
        self.tuning = tuning
        self._sums = {}
        self._classes = {}

    def plan(self, state, day: int, slots: int) -> list:
        """The day's upgrades as `{deployment_id, ecosystem, package, version}` dicts."""
        if slots <= 0:
            return []
        self._sums, self._classes = {}, {}
        pairs = self._pairs(state, day)
        groups = self._groups(pairs)
        chosen, assigned = self._choose(groups, pairs, slots)
        done = {(pair.deployment_id, pair.key) for pair in assigned}
        upgrades = [(pair.deployment_id, pair.key, group.version)
                    for pair, (_, group) in assigned.items()]
        used = len(chosen)
        upgrades += self._joiners(state, day, chosen, done)
        if self.tuning.spare and used < slots:
            upgrades += self._spare(state, day, done, slots - used)
        upgrades.sort(key=lambda u: (u[0], split_key(u[1])))
        return [self._upgrade(state, *upgrade) for upgrade in upgrades]

    @staticmethod
    def _upgrade(state, deployment_id, key, version):
        ecosystem, package = split_key(key)
        return {"deployment_id": deployment_id, "ecosystem": ecosystem, "package": package,
                "version": state.release_of(key, version)}

    # ---- what each deployment's package could do ----------------------------------------

    def _pairs(self, state, day):
        found = []
        for deployment_id in state.deployment_ids:
            deployment = state.deployments[deployment_id]
            exposures = state.exposures[deployment_id]
            if not exposures or not deployment.patchable(day):
                continue
            urgency = 1.0 + self.tuning.urgency * (deployment.next_window_gap(day) - 1)
            by_package = {}
            for advisory_id, exposure in exposures.items():
                by_package.setdefault(state.advisories[advisory_id].key, []).append(
                    (advisory_id, exposure))
            for key, open_here in by_package.items():
                options = self._options(state, deployment, key, open_here, day)
                if options:
                    found.append(_Pair(deployment_id, key,
                                       {v: b * urgency for v, b in options.items()}))
        return found

    def _versions(self, state, key):
        """The versions of a package worth telling apart: of those with the same advisories
        around them, the newest. As `[(version key, advisory ids it is inside)]`, oldest first."""
        found = self._classes.get(key)
        if found is None:
            newest = {}
            for version in state.targets.get(key, ()):
                newest[state.cover(key, version)] = version
            found = sorted(((version, cover) for cover, version in newest.items()),
                           key=lambda item: item[0])
            self._classes[key] = found
        return found

    def _options(self, state, deployment, key, open_here, day):
        """`{version key: benefit}` of each newer version that closes at least one of the open
        exposures of a package."""
        running = deployment.packages[key][0]
        held = {advisory_id for advisory_id, _ in open_here}
        value = None
        options = {}
        for version, cover in self._versions(state, key):
            if version <= running or held <= cover:
                continue
            if value is None:
                value = {advisory_id: self._carried(state.advisories[advisory_id], deployment,
                                                    exposure.fix_by, day)
                         for advisory_id, exposure in open_here}
            gain = sum(v for a, v in value.items() if a not in cover)
            cost = 0.0
            for advisory_id in cover - held:
                advisory = state.advisories[advisory_id]
                cost += self._carried(advisory, deployment,
                                      rules.fix_by(day + 1, advisory.severity), day)
            options[version] = gain - cost
        return options

    @staticmethod
    def _groups(pairs):
        """The slots on offer. A `plain` package takes a slot per upgrade, so each of its pairs
        offers its best version only; another ecosystem's package offers each version."""
        groups = {}
        for pair in pairs:
            if split_key(pair.key)[0] == PLAIN:
                version = max(pair.options, key=lambda v: (pair.options[v], v))
                group = _Group(pair.key, version)
                group.members.append((pair, pair.options[version]))
                groups[(pair.key, version, pair.deployment_id)] = group
                continue
            for version, benefit in pair.options.items():
                group = groups.get((pair.key, version))
                if group is None:
                    group = groups[(pair.key, version)] = _Group(pair.key, version)
                group.members.append((pair, benefit))
        return list(groups.values())

    # ---- filling the slots --------------------------------------------------------------

    def _choose(self, groups, pairs, slots):
        """The groups to take and the pair assigned to each: `(chosen, {pair: (benefit,
        group)})`. Greedy by what a group adds, then, while slots remain, whatever closes the
        rest."""
        chosen, assigned = [], {}
        self._greedy(groups, chosen, assigned, slots)
        if len(chosen) < slots:
            self._cover_rest(groups, pairs, chosen, assigned, slots)
        return chosen, assigned

    @staticmethod
    def _gain(group, assigned):
        total = 0.0
        for pair, benefit in group.members:
            have = assigned.get(pair)
            base = have[0] if have else 0.0
            if benefit > base:
                total += benefit - base
        return total

    @staticmethod
    def _take(group, chosen, assigned, forced=False):
        """Take a group: each of its pairs moves to it if that is better than where it is
        (and, when `forced`, even if it is not assigned yet and the move is a loss)."""
        chosen.append(group)
        for pair, benefit in group.members:
            have = assigned.get(pair)
            if (have is None and forced) or benefit > (have[0] if have else 0.0):
                assigned[pair] = (benefit, group)

    def _greedy(self, groups, chosen, assigned, slots):
        """Take the group that adds the most, again and again (lazily: a group's gain only
        falls as others are taken), while one adds something. A group left with no pair, because
        its pairs found better places, is given back and the slot used again."""
        given_back = set()
        while True:
            heap = []
            for number, group in enumerate(groups):
                gain = self._gain(group, assigned)
                if gain > EPSILON and group not in given_back and group not in chosen:
                    heap.append((-gain, number, group))
            heapq.heapify(heap)
            while heap and len(chosen) < slots:
                _, number, group = heapq.heappop(heap)
                gain = self._gain(group, assigned)
                if gain <= EPSILON:
                    continue
                if heap and gain < -heap[0][0] - EPSILON:
                    heapq.heappush(heap, (-gain, number, group))
                    continue
                self._take(group, chosen, assigned)
            used = {id(group) for _, group in assigned.values()}
            empty = [group for group in chosen if id(group) not in used]
            if not empty:
                return
            for group in empty:
                chosen.remove(group)
            given_back.update(empty)

    def _cover_rest(self, groups, pairs, chosen, assigned, slots):
        """Slots remain, so rule 4 wants every pair that something closes taken care of: join
        the groups already taken where they close something, and take more where they do not.
        """
        while True:
            joined, missing = {}, []
            for pair in pairs:
                if pair in assigned:
                    continue
                best = None
                for group in chosen:
                    if group.key != pair.key or split_key(group.key)[0] == PLAIN:
                        continue            # a `plain` upgrade takes a slot of its own
                    benefit = pair.options.get(group.version)
                    if benefit is not None and (best is None or benefit > best[0]):
                        best = (benefit, group)
                if best is None:
                    missing.append(pair)
                else:
                    joined[pair] = best
            if not missing:
                assigned.update(joined)
                return
            if len(chosen) >= slots:
                return
            wanted = set(missing)
            best = None
            for group in groups:
                if group in chosen:
                    continue
                covered = [benefit for pair, benefit in group.members if pair in wanted]
                if not covered:
                    continue
                score = (len(covered), sum(covered))
                if best is None or score > best[0]:
                    best = (score, group)
            self._take(best[1], chosen, assigned, forced=True)

    # ---- upgrades that cost nothing, and slots nothing else wanted -----------------------

    @staticmethod
    def _joiners(state, day, chosen, done):
        """Deployments that can move to a version already taken without opening an exposure
        join it at no cost (a `plain` upgrade takes its own slot, so only other ecosystems)."""
        joined = []
        for group in chosen:
            if split_key(group.key)[0] == PLAIN:
                continue
            cover = state.cover(group.key, group.version)
            for deployment_id in sorted(state.running.get(group.key, ())):
                deployment = state.deployments[deployment_id]
                running = deployment.packages[group.key][0]
                if (deployment_id, group.key) in done or running >= group.version \
                        or not deployment.patchable(day) \
                        or not cover <= state.cover(group.key, running):
                    continue
                done.add((deployment_id, group.key))
                joined.append((deployment_id, group.key, group.version))
        return joined

    @staticmethod
    def _spare(state, day, done, room):
        """Upgrades to the newest release that open no exposure, for slots nothing closes."""
        offers = {}
        for deployment_id in state.deployment_ids:
            deployment = state.deployments[deployment_id]
            if not deployment.patchable(day):
                continue
            for key, (running, _) in deployment.packages.items():
                targets = state.targets.get(key)
                if not targets or (deployment_id, key) in done or targets[-1] <= running:
                    continue
                newest = targets[-1]
                if not state.cover(key, newest) <= state.cover(key, running):
                    continue
                score = deployment.criticality * (len(targets) - bisect.bisect_right(targets,
                                                                                       running))
                slot = (key, newest) if split_key(key)[0] != PLAIN else (key, newest,
                                                                          deployment_id)
                offer = offers.setdefault(slot, [0, []])
                offer[0] += score
                offer[1].append(deployment_id)
        best = sorted(offers.items(), key=lambda item: (-item[1][0], item[0][0], item[0][-1]))
        upgrades = []
        for slot, (_, deployment_ids) in best[:room]:
            upgrades += [(deployment_id, slot[0], slot[1]) for deployment_id in deployment_ids]
        return upgrades

    # ---- valuing an exposure -------------------------------------------------------------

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
