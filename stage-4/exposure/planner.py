"""Choosing a day's upgrades.

The constraints are the specification's (stage 1, section 1, rules 3 and 4, with stage 2's
slots and stage 3's requirements): only deployments whose windows include the day and that no
freeze covers, only packages they run, only to a released version that is not yanked and is
newer than the one running, one upgrade per deployment and package, at most `slots` slots
(the upgrades of one `wren`, `heron` or `crane` package to one version share a slot, every
`plain` upgrade takes its own), and the upgrades of one deployment, carried out together,
leave every requirement of an upgraded package and on an upgraded package holding. No slot
stays unused while some set of upgrades of one deployment could still be added and close an
exposure.

Within those constraints the planner minimises the loss (stage 1, section 11). A deployment's
choice is a **bundle**: a set of upgrades that rule 3 allows, found from an upgrade that
closes an exposure by mending whatever it breaks (moving the required package into its range,
or the requiring one to a newer release). A bundle is worth the weight it removes over a
horizon of days (an exposure's weight steps up five-fold the day after its fix-by day and
ten-fold once its advisory is exploited, and an advisory that is not yet exploited carries
its likelihood as the chance that it will be) less the weight of the exposures it opens.
Bundles of many deployments share the slots of the upgrades they have in common, so the
slots are filled greedily by what a set of slots adds across the fleet. Slots that remain
go, as rule 4 demands, to whatever else could still close an exposure.
"""
import itertools
import math
from dataclasses import dataclass

from . import rules
from .state import PLAIN, split_key

EPSILON = 1e-9
PLAIN_PREFIX = PLAIN + "/"
SUBSETS = 6                         # largest set of new slots whose every subset is tried
TRIES = 3                           # newest versions of a kind tried when choosing, not proving
KINDS = 2                           # kinds of upgrade of a package tried when choosing
TRIED = 150                         # sets of moves tried to carry out one upgrade when choosing


@dataclass(frozen=True)
class Tuning:
    """Knobs of the planner; the defaults are the ones the service runs with."""
    horizon: int = 12               # days of weight a closed exposure is valued by
    exploit_scale: float = 1.0      # share of an advisory's likelihood counted as the chance
                                    # of its being exploited; 0 counts only known exploits
    exploit_days: float = 10.0      # mean days from publication to exploitation, when it is
    urgency: float = 0.1            # extra value of acting today per day to the next window


class Bundle:  # pylint: disable=too-few-public-methods
    """A set of upgrades of one deployment that rule 3 allows, with what it is worth."""
    __slots__ = ("site", "moves", "value", "slots")

    def __init__(self, site, moves, value):
        self.site = site
        self.moves = moves            # ((package key, version key), ...) in package order
        self.value = value
        self.slots = site.slot_set(moves)


class Site:  # pylint: disable=too-many-instance-attributes
    """A deployment a plan may upgrade, with what its upgrades depend on."""

    def __init__(self, planner, state, deployment, day):
        self.planner, self.state, self.deployment, self.day = planner, state, deployment, day
        self.deployment_id = deployment.deployment_id
        self.running = {key: version for key, (version, _) in deployment.packages.items()}
        self.held = {}                # package key -> {advisory id: exposure}
        self.accepted = {}            # advisory id -> days from the plan's the risk is accepted
        for advisory_id, exposure in state.exposures[self.deployment_id].items():
            self.held.setdefault(state.advisories[advisory_id].key, {})[advisory_id] = exposure
            until = state.accepted_until(self.deployment_id, advisory_id, day)
            if until is not None:
                self.accepted[advisory_id] = until - day + 1
        self.requirers = {}           # package key -> [(requiring package key, lower, upper)]
        for key, version in self.running.items():
            for dep, lower, upper in state.requirements(key, version):
                if dep in self.running:
                    self.requirers.setdefault(dep, []).append((key, lower, upper))
        self.urgency = 1.0 + planner.tuning.urgency * (deployment.next_window_gap(day) - 1)
        self._values, self._newer, self._carried = {}, {}, {}
        self.starts = self._starts()
        self.bundles = []             # what the deployment may choose, once generated

    # ---- what a deployment's package may move to ----------------------------------------

    def newer(self, key):
        """The versions a package may move to, oldest first."""
        found = self._newer.get(key)
        if found is None:
            targets = self.state.targets.get(key, ())
            running = self.running[key]
            low, high = 0, len(targets)
            while low < high:
                middle = (low + high) // 2
                if targets[middle] <= running:
                    low = middle + 1
                else:
                    high = middle
            found = self._newer[key] = targets[low:]
        return found

    def _starts(self):
        """`(package key, version key)` of every upgrade that closes an open exposure that is not
        accepted on the plan's day (rule 4 does not count the accepted ones)."""
        found = []
        for key, held in self.held.items():
            wanted = set(held) - self.accepted.keys()
            if not wanted:
                continue
            for version in self.newer(key):
                if wanted - self.state.cover(key, version):
                    found.append((key, version))
        return found

    def value(self, key, version):
        """What moving a package to a version is worth: the weight of the exposures it closes
        less that of the ones it opens, over the horizon."""
        found = self._values.get((key, version))
        if found is None:
            held = self.held.get(key, {})
            cover = self.state.cover(key, version)
            found = 0.0
            for advisory_id, exposure in held.items():
                if advisory_id not in cover:
                    advisory = self.state.advisories[advisory_id]
                    found += self._weight(advisory_id, rules.fix_by(exposure.opened_day,
                                                                     advisory.severity),
                                          self.accepted.get(advisory_id, 0))
            for advisory_id in cover:
                if advisory_id not in held:
                    advisory = self.state.advisories[advisory_id]
                    found -= self._weight(advisory_id, rules.fix_by(self.day + 1,
                                                                     advisory.severity))
            found *= self.urgency
            self._values[(key, version)] = found
        return found

    def _weight(self, advisory_id, fix_by, accepted=0):
        found = self._carried.get((advisory_id, fix_by, accepted))
        if found is None:
            found = self._carried[(advisory_id, fix_by, accepted)] = self.planner.carried(
                self.state.advisories[advisory_id], self.deployment, fix_by, self.day, accepted)
        return found

    # ---- rule 3 ---------------------------------------------------------------------------

    def broken(self, moved):
        """The first requirement that does not hold once `moved` ({package key: version key})
        is carried out, though it is of an upgraded package or on one, as `(requiring package,
        required package, lower, upper)`; None when every one holds."""
        needs, running = self.state.needs, self.running
        for key, version in moved.items():
            for dep, lower, upper in needs.get(key, {}).get(version, ()):
                there = moved.get(dep) or running.get(dep)
                if there is None or (lower is not None and there < lower) \
                        or (upper is not None and there >= upper):
                    return key, dep, lower, upper
        for dep, version in moved.items():
            for holder, lower, upper in self.requirers.get(dep, ()):
                if holder not in moved and ((lower is not None and version < lower)
                                            or (upper is not None and version >= upper)):
                    return holder, dep, lower, upper
        return None

    def all_broken(self, moved):
        """Every requirement that `broken` could name."""
        needs, running = self.state.needs, self.running
        for key, version in moved.items():
            for dep, lower, upper in needs.get(key, {}).get(version, ()):
                there = moved.get(dep) or running.get(dep)
                if there is None or (lower is not None and there < lower) \
                        or (upper is not None and there >= upper):
                    yield key, dep, lower, upper
        for dep, version in moved.items():
            for holder, lower, upper in self.requirers.get(dep, ()):
                if holder not in moved and ((lower is not None and version < lower)
                                            or (upper is not None and version >= upper)):
                    yield holder, dep, lower, upper

    def _options(self, moved, problem, budget):
        """The moves that could mend a broken requirement and fit the `budget` (the slots
        taken, how many more may be): the required package into its range or the requiring one
        to a newer release, the likeliest first."""
        holder, dep, lower, upper = problem
        taken, spare = budget
        options = []
        if dep not in moved and dep in self.running:
            options += [(dep, v) for v in self.newer(dep)
                        if (lower is None or v >= lower) and (upper is None or v < upper)]
        if holder not in moved:
            options += [(holder, v) for v in self.newer(holder)]
        if spare <= 0:
            options = [option for option in options if self._slot(*option) in taken]
        options.sort(key=lambda option: (self.value(*option), option[1]), reverse=True)
        return options

    def slot_set(self, moves):
        """The slots upgrades take, as a set: `(package key, version key)` for a package
        of an ecosystem that shares them, with the deployment for a `plain` one."""
        return frozenset(self._slot(key, version) for key, version in moves)

    def _slot(self, key, version):
        return (key, version, self.deployment_id) if key.startswith(PLAIN_PREFIX) \
            else (key, version)

    def _new_slots(self, extra, chosen):
        """How many slots `extra` ({package key: version key}) takes beyond the `chosen` ones."""
        return sum(self._slot(key, version) not in chosen for key, version in extra.items())

    def mend(self, base, start, chosen, room, limit=None):
        """Moves, besides those of `base` ({package key: version key}), that carry out `start`
        and leave every requirement holding, and that take at most `room` slots beyond the
        `chosen` ones; None when there are none. Whatever is broken is mended by moving the
        required package into its range or the requiring one to a newer release; a package
        moves once. Every set that rule 3 allows holds one such set of moves, so none is
        missed, unless the search is given up after `limit` sets tried (to choose, not to
        prove)."""
        extra = {start[0]: start[1]}
        if self._new_slots(extra, chosen) > room:
            return None
        moved = {**base, **extra}
        problem = self.broken(moved)
        if problem is None:
            return extra
        return self._mend(extra, moved, problem, (chosen, room, limit or math.inf), set())

    def _mend(self, extra, moved, problem, budget, seen):
        if len(seen) > budget[2]:
            return None
        taken = budget[0]
        fits = (taken, budget[1] - self._new_slots(extra, taken))
        options = self._options(moved, problem, fits)
        for other in self.all_broken(moved):
            if other != problem:
                more = self._options(moved, other, fits)
                if len(more) < len(options):
                    options = more
                if not options:
                    return None
        for key, version in options:
            more = {**extra, key: version}
            marker = frozenset(more.items())
            if marker in seen:
                continue
            seen.add(marker)
            if self._new_slots(more, taken) > budget[1]:
                continue
            now = {**moved, key: version}
            found = self.broken(now)
            if found is None:
                return more
            found = self._mend(more, now, found, budget, seen)
            if found is not None:
                return found
        return None

    def generate(self, base, chosen, room, thorough=True):
        """The bundles that add to `base` an upgrade that closes an open exposure: from every
        such upgrade, or, not `thorough`, from the newest few of each set of versions that
        leave the same exposures open (the rest are worth the same) that is worth anything."""
        found = {}
        for tries in [[start] for start in self.starts] if thorough else self._kinds():
            for key, version in tries:
                if key in base:
                    break
                extra = self.mend(base, (key, version), chosen, room,
                                  None if thorough else TRIED)
                if extra is not None:
                    moves = tuple(sorted(extra.items()))
                    if moves not in found:
                        found[moves] = Bundle(self, moves,
                                              sum(self.value(*move) for move in moves))
                    break
        return self._lean(found.values())

    def _kinds(self):
        """For choosing, not proving: of each package's upgrades, those that leave the same
        exposures open are worth the same, so the newest of each kind is tried (the next newest
        when it cannot be carried out) and only the `KINDS` kinds worth the most are."""
        kinds = {}
        for key, version in self.starts:
            kinds.setdefault((key, self.state.cover(key, version)), []).append(version)
        best = {}
        for (key, cover), versions in kinds.items():
            worth = self.value(key, versions[-1])
            if worth > 0.0:
                best.setdefault(key, []).append((worth, [(key, v) for v in reversed(versions)]))
        return [tries[:TRIES] for found in best.values()
                for _, tries in sorted(found, key=lambda item: -item[0])[:KINDS]]

    @staticmethod
    def _lean(bundles):
        """The bundles that no other is as good as at no more slots."""
        kept = []
        for bundle in sorted(bundles, key=lambda b: (len(b.slots), -b.value)):
            if not any(other.slots <= bundle.slots and other.value >= bundle.value - EPSILON
                       for other in kept):
                kept.append(bundle)
        return kept


class Planner:
    """Chooses upgrades with a `Tuning`."""

    def __init__(self, tuning: Tuning = Tuning()):
        self.tuning = tuning
        self._sums = {}

    def plan(self, state, day: int, slots: int) -> list:
        """The day's upgrades as `{deployment_id, ecosystem, package, version}` dicts."""
        if slots <= 0:
            return []
        self._sums = {}
        sites = [Site(self, state, state.deployments[deployment_id], day)
                 for deployment_id in state.deployment_ids
                 if state.exposures[deployment_id] and state.deployments[deployment_id].patchable(day)]
        sites = [site for site in sites if site.starts]
        chosen = self._fill(sites, slots)
        upgrades = sorted(
            ((site.deployment_id, key, version) for site, bundles in chosen.items()
             for bundle in bundles for key, version in bundle.moves),
            key=lambda u: (u[0], split_key(u[1])))
        for site in sites:
            site.bundles = []             # a site and its bundles refer to each other
        return [self._upgrade(state, *upgrade) for upgrade in upgrades]

    @staticmethod
    def _upgrade(state, deployment_id, key, version):
        ecosystem, package = split_key(key)
        return {"deployment_id": deployment_id, "ecosystem": ecosystem, "package": package,
                "version": state.release_of(key, version)}

    # ---- filling the slots --------------------------------------------------------------

    def _fill(self, sites, slots):
        """`{site: [bundles]}`: first what pays, sharing slots across the fleet, then, while
        slots remain, whatever else could close an exposure."""
        for site in sites:
            site.bundles = site.generate({}, frozenset(), slots, thorough=False)
        plan = self._greedy(sites, slots)
        self._joined(sites, plan)
        before = self._used(plan)
        self._forced(sites, plan, slots)
        if self._used(plan) != before:
            self._joined(sites, plan)
        return plan

    def _joined(self, sites, plan):
        """A deployment takes, besides what it has been given, every set of upgrades that pays
        and needs no slot beyond those taken: it joins the slots of others."""
        chosen = self._used(plan)           # no bundle here adds a slot, so it stays the same
        asked = sites
        while asked:
            found = []
            for site in asked:
                paying = [bundle for bundle in self._extend(site, plan, chosen, 0)
                          if bundle.value > EPSILON]
                if paying:
                    found.append(max(paying, key=lambda bundle: bundle.value))
            for bundle in found:
                plan.setdefault(bundle.site, []).append(bundle)
            asked = [bundle.site for bundle in found]     # the others have nothing more to join

    @staticmethod
    def _used(plan):
        return frozenset(slot for bundles in plan.values() for bundle in bundles
                         for slot in bundle.slots)

    @staticmethod
    def _merge(site, held, bundle):
        """What a deployment gains by taking `bundle` besides the bundles `held`, which it
        replaces where they move the same package: `(gain, bundles it would then have)`; None
        when rule 3 does not allow the upgrades together."""
        names = {key for key, _ in bundle.moves}
        kept = [other for other in held if not names.intersection(key for key, _ in other.moves)]
        moved = {key: version for other in kept for key, version in other.moves}
        moved.update(bundle.moves)
        if site.broken(moved) is not None:
            return None
        return bundle.value - sum(other.value for other in held if other not in kept), \
            kept + [bundle]

    def _greedy(self, sites, slots):  # pylint: disable=too-many-locals
        """The bundles each deployment takes, `{site: [bundles]}`: slots are added in sets, the
        set that adds the most per slot first, and a deployment takes the bundles that pay
        with the slots taken so far."""
        assigned = {}
        while True:
            chosen = self._used(assigned)
            room = slots - len(chosen)
            free, wanted = [], {}
            for site in sites:
                held = assigned.get(site, [])
                for bundle in site.bundles:
                    merged = self._merge(site, held, bundle)
                    if merged is None or merged[0] <= EPSILON:
                        continue
                    need = bundle.slots - chosen
                    if not need:
                        free.append(bundle)
                    elif len(need) <= room:
                        row = wanted.setdefault(need, {})
                        if merged[0] > row.get(site, (0.0, None))[0]:
                            row[site] = (merged[0], bundle)
            if free:
                self._take(assigned, free)
                continue
            best = self._best_slots(wanted)
            if best is None:
                return assigned
            self._take(assigned, best)

    def _take(self, assigned, bundles):
        """Give each deployment the bundles, one after another, that still pay."""
        for bundle in bundles:
            merged = self._merge(bundle.site, assigned.get(bundle.site, []), bundle)
            if merged is not None and merged[0] > EPSILON:
                assigned[bundle.site] = merged[1]

    @staticmethod
    def _best_slots(wanted):
        """The bundles that taking the set of new slots adding the most per slot brings, or
        None when nothing adds anything."""
        top = None
        for need in wanted:
            table = {}
            members = [need] if len(need) > SUBSETS else [
                frozenset(part) for size in range(1, len(need) + 1)
                for part in itertools.combinations(sorted(need, key=repr), size)]
            for part in members:
                for site, (gain, bundle) in wanted.get(part, {}).items():
                    if gain > table.get(site, (0.0, None))[0]:
                        table[site] = (gain, bundle)
            gain = sum(found for found, _ in table.values())
            score = gain / len(need)
            if gain > EPSILON and (top is None or score > top[0] + EPSILON):
                top = (score, [bundle for _, bundle in table.values()])
        return None if top is None else top[1]

    def _forced(self, sites, plan, slots):
        """Rule 4: while slots remain and some set of upgrades of one deployment, added to the
        plan, would close an exposure, add the best such set."""
        # (the room each list was made for, the bundles that fit it): a list made for more room
        # than there is may miss a set that fits, so one is made again before concluding
        listed = {site: (None, site.bundles) for site in sites if site not in plan}
        while True:
            chosen = self._used(plan)
            room = slots - len(chosen)
            if room <= 0:
                return
            for site in sites:
                if site not in listed:
                    listed[site] = (room, self._extend(site, plan, chosen, room))
            best = self._cheapest(listed, chosen, room)
            if best is None:
                for site in [s for s in sites if listed[s][0] != room]:
                    listed[site] = (room, self._extend(site, plan, chosen, room))
                best = self._cheapest(listed, chosen, room)
                if best is None:
                    return
            site, bundle = best
            plan.setdefault(site, []).append(bundle)
            del listed[site]

    @staticmethod
    def _extend(site, plan, chosen, room):
        """The bundles that add to what the plan already does with a deployment."""
        base = {key: version for bundle in plan.get(site, ()) for key, version in bundle.moves}
        return site.generate(base, chosen, room)

    @staticmethod
    def _cheapest(listed, chosen, room):
        """The `(site, bundle)` to add: one that costs no slot first, then the one that is worth
        the most per slot (a loss the least), or None when none fits."""
        best = None
        for site, (_, bundles) in listed.items():
            for bundle in bundles:
                need = len(bundle.slots - chosen)
                if need <= room:
                    score = (1, bundle.value) if need == 0 else (0, bundle.value / need)
                    if best is None or score > best[0]:
                        best = (score, site, bundle)
        return None if best is None else best[1:]

    # ---- valuing an exposure -------------------------------------------------------------

    def carried(self, advisory, deployment, fix_by, day, accepted=0):
        """The weight an exposure carries over the horizon if it stays open; the first
        `accepted` days of it, the risk being accepted, weigh nothing."""
        horizon = self.tuning.horizon
        sums = self._expected_exploit_sums(advisory, day)
        late_from = min(horizon, max(0, fix_by - day + 1))
        free = min(horizon, accepted)
        total = rules.OVERDUE_FACTOR * (sums[horizon] - sums[max(late_from, free)])
        if free < late_from:
            total += sums[late_from] - sums[free]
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
