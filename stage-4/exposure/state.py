"""The service's world: teams, deployments, releases, advisories, exposures, plans.

`State.apply` is the only way the world changes. Every accepted request becomes one event
(a plain dict); the live service and the restart/import replay both apply the same events,
so what is restored is exactly what was answered. Events written by earlier stages are applied
as they were: they name no ecosystem (stage 1), require nothing (stage 2), amend nothing and
carry no `since` (stage 3).

A package is named `"<ecosystem>/<name>"` inside the service ("package key"). A version is
its sort key from `versions.order_key`; the text it was written with is kept beside it.

The past is kept beside the present (`model`, `history`): every exposure ever opened with the
days it was open, for each deployment its scans in moment order, its settings by day, and for
each advisory its revisions. A scan that lags is put into the past, and the exposures of its
deployment are worked out again; everything else arrives in moment order.
"""
import bisect

from . import versions
from .history import Tracker, replay
from .model import (PLAIN, Advisory, Deployment, Scan,  # noqa: F401  re-exported
                    package_key, split_key)

CACHED_DAYS = 24                      # past days whose open exposures are kept sorted
KNOWN_KEPT = 3000                     # deployments as known at some time that are kept


class State:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Everything the service knows after one `/_test/reset` and the events since."""

    def __init__(self, reset: dict):
        self.reset_body = reset
        self.day = 0
        self.version = 0                  # events applied; the next event's `seq`
        self.floor = 0                    # the first day the past can be read from
        self.cutoff = 0                   # the day before which no scan, and no `known`, is
        self.callers = {}                 # token -> ("feed",) / ("scanner",) / ("ops",) / ("team", id)
        self.tokens_ever = set()
        self.current_token = {}           # caller -> its present token
        self.deployments = {}
        self.deployment_ids = []          # sorted
        self.team_deployments = {}        # team id -> sorted deployment ids
        self.releases = {}                # package key -> sorted version keys released
        self.release_text = {}            # package key -> {version key: text as released}
        self.needs = {}                   # package key -> {version key: ((package key, lower, upper), ...)}
        self.yanked = {}                  # package key -> version keys yanked
        self.targets = {}                 # package key -> sorted version keys released, not yanked
        self.advisories = {}
        self.by_package = {}              # package key -> advisories in publication order
        self.trackers = {}                # deployment id -> its Tracker
        self.exposures = {}               # deployment id -> {advisory id -> Exposure}, open now
        self.history = {}                 # deployment id -> every Exposure it has had
        self.acceptances = {}             # (deployment id, advisory id) -> [(from, until)]
        self.running = {}                 # package key -> ids of deployments that run it
        self.plans = {}                   # day -> plan record
        self.responses = {}               # (caller, idempotency key) -> stored response
        self.raised = ([], [])            # the days the highest accepted day rose to, and the
                                          # `seq` of the request that raised it
        self.late = []                    # (seq, day, deployment id) of each scan put into the past
        self._cover = {}
        self._days = {}                   # past day -> the exposures open at its end, sorted
        self._known = {}                  # (deployment id, requests accepted) -> its timeline then
        self._install(reset)

    def _install(self, reset: dict):
        for role, field in (("feed", "feed_token"), ("scanner", "scanner_token"),
                            ("ops", "ops_token")):
            self._give((role,), reset[field])
        for team in reset["teams"]:
            self.team_deployments[team["team_id"]] = []
            self._give(("team", team["team_id"]), team["token"])
        for row in reset["deployments"]:
            deployment = Deployment(row["deployment_id"], row["team_id"], row["criticality"],
                                    row["windows"])
            self.deployments[deployment.deployment_id] = deployment
            self._track(deployment.deployment_id, Tracker(deployment.deployment_id,
                                                          self.by_package))
            self.team_deployments[deployment.team_id].append(deployment.deployment_id)
        self.deployment_ids = sorted(self.deployments)
        for ids in self.team_deployments.values():
            ids.sort()

    def _track(self, deployment_id, tracker):
        self.trackers[deployment_id] = tracker
        self.exposures[deployment_id] = tracker.held
        self.history[deployment_id] = tracker.made

    def _give(self, caller, token):
        old = self.current_token.get(caller)
        if old is not None:
            del self.callers[old]
        self.callers[token] = caller
        self.current_token[caller] = token
        self.tokens_ever.add(token)

    # ---- reading ------------------------------------------------------------------------

    def release_of(self, key: str, version):
        """The text a version key was released as, or None if it is not released."""
        return self.release_text.get(key, {}).get(version)

    def requirements(self, key: str, version):
        """What the release of a package at a version key requires, as `((package key, lower
        version key or None, upper version key or None), ...)`."""
        return self.needs.get(key, {}).get(version, ())

    def cover(self, key: str, version):
        """The ids of the advisories of a package, as they are now, that a version key is
        inside."""
        cache = self._cover.setdefault(key, {})
        found = cache.get(version)
        if found is None:
            found = frozenset(a.advisory_id for a in self.by_package.get(key, ())
                              if a.covers(version))
            cache[version] = found
        return found

    def tops_of(self, packages: dict) -> dict:
        """For each package a deployment runs, the names of the top-level packages that bring
        it in: those no other package it runs requires, from which following requirements
        between the packages it runs reaches it (a top-level package reaches itself)."""
        edges = {key: [need[0] for need in self.requirements(key, version[0])
                       if need[0] in packages]
                 for key, version in packages.items()}
        required = {need for found in edges.values() for need in found}
        via = {key: set() for key in packages}
        for top in sorted(packages.keys() - required):
            name = split_key(top)[1]
            seen, stack = set(), [top]
            while stack:
                key = stack.pop()
                if key not in seen:
                    seen.add(key)
                    via[key].add(name)
                    stack.extend(edges[key])
        return {key: sorted(names) for key, names in via.items()}

    def accepted_until(self, deployment_id, advisory_id, day):
        """The highest `until` among the acceptances of a deployment's exposure to an advisory
        that cover `day`, or None."""
        found = None
        for start, until in self.acceptances.get((deployment_id, advisory_id), ()):
            if start <= day <= until and (found is None or until > found):
                found = until
        return found

    def open_at(self, day: int) -> list:
        """The exposures open at the end of a past `day`, in (deployment id, advisory id)
        order."""
        found = self._days.get(day)
        if found is not None:
            return found
        rows = sorted((e for made in self.history.values() for e in made if e.open_at(day)),
                      key=lambda e: (e.deployment_id, e.advisory_id))
        if day < self.day:              # the past does not change; today still may
            if len(self._days) >= CACHED_DAYS:
                self._days.pop(next(iter(self._days)))
            self._days[day] = rows
        return rows

    def known_timeline(self, deployment_id: str, horizon: int):
        """`(scans, their days, Tracker)` of a deployment as the service knew it when it had
        accepted `horizon` requests: without the scans that came later (those dated before the
        present are late ones). What it shows after the day the service knew is not meant to
        be read; so it never changes and is kept."""
        key = (deployment_id, horizon)
        found = self._known.get(key)
        if found is None:
            if len(self._known) >= KNOWN_KEPT:
                self._known.clear()
            scans = [s for s in self.deployments[deployment_id].scans if s.seq < horizon]
            found = self._known[key] = (scans, [s.day for s in scans],
                                        replay(self, deployment_id, scans))
        return found

    def unknown_from(self, known: int):
        """The `seq` of the first request accepted with a day after `known`: what the service
        knew at the end of day `known` is what it had accepted before that. None when no
        request has come with a later day."""
        found = bisect.bisect_right(self.raised[0], known)
        return self.raised[1][found] if found < len(self.raised[1]) else None

    # ---- changing -----------------------------------------------------------------------

    def apply(self, event: dict):
        """Apply one accepted event."""
        getattr(self, "_on_" + event["t"])(event)
        day = event.get("day")
        if day is not None and day > self.day:
            self.raised[0].append(day)
            self.raised[1].append(self.version)
            self.day = day
        self.version += 1

    def _on_release(self, event):
        ecosystem = event.get("ecosystem", PLAIN)
        key = package_key(ecosystem, event["package"])
        version = versions.order_key(ecosystem, event["version"])
        bisect.insort(self.releases.setdefault(key, []), version)
        bisect.insort(self.targets.setdefault(key, []), version)
        self.release_text.setdefault(key, {})[version] = event["version"]
        parse = lambda text: None if text is None else versions.order_key(ecosystem, text)
        self.needs.setdefault(key, {})[version] = tuple(
            (package_key(ecosystem, need["package"]), parse(need["range"]["introduced"]),
             parse(need["range"]["fixed"])) for need in event.get("requires", ()))

    def _on_yank(self, event):
        ecosystem = event.get("ecosystem", PLAIN)
        key = package_key(ecosystem, event["package"])
        version = versions.order_key(ecosystem, event["version"])
        self.yanked.setdefault(key, set()).add(version)
        targets = self.targets[key]
        del targets[bisect.bisect_left(targets, version)]

    def _on_freeze(self, event):
        self.deployments[event["deployment_id"]].freezes.append((event["from"], event["until"]))

    def _on_floor(self, event):
        self.floor = max(self.floor, event["day"])

    def _on_cutoff(self, event):
        self.cutoff = max(self.cutoff, event["day"])

    def _on_advisory(self, event):
        advisory = Advisory(event["advisory"], event["day"], self.version)
        self.advisories[advisory.advisory_id] = advisory
        self.by_package.setdefault(advisory.key, []).append(advisory)
        self._revised(advisory, event["day"], advisory.ranges)

    def _on_amendment(self, event):
        advisory = self.advisories[event["advisory_id"]]
        advisory.amend(event["day"], self.version, event.get("ranges"), event.get("severity"))
        if "ranges" in event:
            self._revised(advisory, event["day"], advisory.ranges)

    def _on_withdrawal(self, event):
        advisory = self.advisories[event["advisory_id"]]
        advisory.withdraw(event["day"], self.version)
        self._revised(advisory, event["day"], None)

    def _revised(self, advisory, day, ranges):
        """Tell the deployments that run the advisory's package what it covers from now."""
        self._cover.pop(advisory.key, None)
        for deployment_id in self.running.get(advisory.key, ()):
            self.trackers[deployment_id].revised(advisory, day, ranges)

    def _on_exploited(self, event):
        advisory = self.advisories[event["advisory_id"]]
        advisory.exploited_day = event.get("since", event["day"])
        advisory.exploited_seq = self.version

    def _on_acceptance(self, event):
        self.acceptances.setdefault((event["deployment_id"], event["advisory_id"]), []).append(
            (event["day"], event["until"]))

    def _on_scan(self, event):
        deployment = self.deployments[event["deployment_id"]]
        day = event["day"]
        packages = {}
        for name, text in event["packages"].items():
            ecosystem, package = split_key(name)
            key = package_key(ecosystem, package)
            packages[key] = (versions.order_key(ecosystem, text), text)
        scan = Scan(day, self.version, packages)
        place = bisect.bisect_right(deployment.scan_days, day)
        deployment.scans.insert(place, scan)
        deployment.scan_days.insert(place, day)
        if place == len(deployment.scans) - 1:
            self._running(deployment, packages)
        if day >= self.day:
            self.trackers[deployment.deployment_id].scanned(
                day, packages, lambda advisory: None if advisory.gone else advisory.ranges)
            return
        self.late.append((self.version, day, deployment.deployment_id))
        self._track(deployment.deployment_id,
                    replay(self, deployment.deployment_id, deployment.scans))
        self._days.clear()

    def _running(self, deployment, packages):
        """The deployment runs `packages` from now."""
        for key in deployment.packages.keys() - packages.keys():
            self.running[key].discard(deployment.deployment_id)
        for key in packages.keys() - deployment.packages.keys():
            self.running.setdefault(key, set()).add(deployment.deployment_id)
        deployment.packages = packages

    def _on_change(self, event):
        self.deployments[event["deployment_id"]].change(
            event["day"], event.get("criticality"), event.get("windows"))

    def _on_token(self, event):
        caller = ("team", event["team_id"]) if "team_id" in event else (event["role"],)
        self._give(caller, event["token"])

    def _on_plan(self, event):
        self.plans[event["day"]] = {"day": event["day"], "slots": event["slots"],
                                    "upgrades": event["upgrades"]}
