"""The service's world: teams, deployments, releases, advisories, exposures, plans.

`State.apply` is the only way the world changes. Every accepted request becomes one event
(a plain dict); the live service and the restart/import replay both apply the same events,
so what is restored is exactly what was answered. Events written by the stage-1 service name
no ecosystem (their packages are in `plain`), and releases written before stage 3 require
nothing.

A package is named `"<ecosystem>/<name>"` inside the service ("package key"). A version is
its sort key from `versions.order_key`; the text it was written with is kept beside it.

The past is kept beside the present: every exposure ever opened with the days it was open,
and for each deployment its scans and its settings by day. A request is never accepted for a
day before the highest accepted one, so what the world looked like at the end of a day before
that is final.
"""
import bisect

from . import rules, versions

PLAIN = "plain"
CACHED_DAYS = 24                      # past days whose open exposures are kept sorted


def package_key(ecosystem: str, name: str) -> str:
    """The key of a package in an ecosystem."""
    return ecosystem + "/" + name


def split_key(key: str):
    """`(ecosystem, name)` of a package key; a key without an ecosystem is in `plain`."""
    ecosystem, slash, name = key.partition("/")
    return (ecosystem, name) if slash else (PLAIN, key)


class Advisory:
    """A published advisory with its ranges parsed once."""
    __slots__ = ("advisory_id", "ecosystem", "package", "key", "raw_ranges", "ranges",
                 "severity", "likelihood", "published_day", "exploited_day")

    def __init__(self, data, published_day):
        self.advisory_id = data["advisory_id"]
        self.ecosystem = data.get("ecosystem", PLAIN)
        self.package = data["package"]
        self.key = package_key(self.ecosystem, self.package)
        self.raw_ranges = data["ranges"]
        parse = lambda text: None if text is None else versions.order_key(self.ecosystem, text)
        self.ranges = [(parse(r["introduced"]), parse(r["fixed"])) for r in self.raw_ranges]
        self.severity = data["severity"]
        self.likelihood = data["likelihood"]
        self.published_day = published_day
        self.exploited_day = None

    def covers(self, version) -> bool:
        """Whether a version key lies inside one of the advisory's ranges."""
        return any(rules.in_range(version, lower, upper) for lower, upper in self.ranges)

    def exploited_by(self, day: int) -> bool:
        """Whether the advisory was flagged as exploited by the end of `day`."""
        return self.exploited_day is not None and self.exploited_day <= day

    def record(self) -> dict:
        """The advisory as the API shows it."""
        return {"advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
                "package": self.package, "ranges": self.raw_ranges,
                "severity": self.severity, "likelihood": self.likelihood,
                "published_day": self.published_day, "exploited_day": self.exploited_day}


class Deployment:  # pylint: disable=too-many-instance-attributes
    """A deployment: its fixed identity, its changeable settings and what it runs."""
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_set",
                 "packages", "last_scan_day", "freezes", "via", "scan_days", "scan_sets",
                 "setting_days", "setting_values")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.set_windows(windows)
        self.packages = {}            # package key -> (version key, version text as scanned)
        self.last_scan_day = None
        self.freezes = []             # [(from, until)]
        self.via = None               # package key -> top-level package names, once worked out
        self.scan_days = []           # the day of each scan, in the order they came,
        self.scan_sets = []           # and what each reported
        self.setting_days = [-1]      # the day each setting began (-1: the reset's),
        self.setting_values = [(criticality, tuple(windows))]

    def set_windows(self, windows):
        """Change the maintenance windows."""
        self.windows = list(windows)
        self.window_set = frozenset(windows)

    def change(self, day, criticality=None, windows=None):
        """Apply a change made on `day`, remembering the settings that went before."""
        if criticality is not None:
            self.criticality = criticality
        if windows is not None:
            self.set_windows(windows)
        self.setting_days.append(day)
        self.setting_values.append((self.criticality, tuple(self.windows)))

    def settings_at(self, day):
        """`(criticality, windows)` at the end of `day`."""
        return self.setting_values[bisect.bisect_right(self.setting_days, day) - 1]

    def scan_at(self, day):
        """The index of the latest scan made by the end of `day`, or None."""
        found = bisect.bisect_right(self.scan_days, day) - 1
        return found if found >= 0 else None

    def frozen(self, day: int) -> bool:
        """Whether a freeze covers `day`."""
        return any(start <= day <= end for start, end in self.freezes)

    def patchable(self, day: int) -> bool:
        """Whether a plan of `day` may upgrade this deployment."""
        return day % 7 in self.window_set and not self.frozen(day)

    def record(self, as_of=None) -> dict:
        """The deployment as the API shows it now, or as it stood at the end of `as_of`."""
        if as_of is None:
            criticality, windows = self.criticality, list(self.windows)
            packages, last = self.packages, self.last_scan_day
        else:
            criticality, windows = self.settings_at(as_of)
            windows = list(windows)
            scan = self.scan_at(as_of)
            packages = self.scan_sets[scan] if scan is not None else {}
            last = self.scan_days[scan] if scan is not None else None
        listed = sorted((split_key(key), text) for key, (_, text) in packages.items())
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": criticality, "windows": windows,
                "packages": [{"ecosystem": eco, "package": name, "version": text}
                             for (eco, name), text in listed],
                "last_scan_day": last}

    def next_window_gap(self, day: int) -> int:
        """Days from `day` to the next day (1..7) of one of the deployment's windows."""
        for gap in range(1, 8):
            if (day + gap) % 7 in self.window_set:
                return gap
        raise ValueError("a deployment has at least one window")


class Exposure:  # pylint: disable=too-few-public-methods
    """One deployment exposed to one advisory; the fix-by day never changes."""
    __slots__ = ("deployment_id", "advisory_id", "opened_day", "fix_by", "versions",
                 "closed_day")

    def __init__(self, deployment_id, advisory_id, opened_day, fix_by, version):
        self.deployment_id = deployment_id
        self.advisory_id = advisory_id
        self.opened_day = opened_day
        self.fix_by = fix_by
        self.versions = [(opened_day, version)]    # (day, text of the scan of that day)
        self.closed_day = None

    @property
    def version(self):
        """The text of the latest scan."""
        return self.versions[-1][1]

    def version_at(self, day):
        """The text of the latest scan made by the end of `day`."""
        for since, text in reversed(self.versions):
            if since <= day:
                return text
        return self.versions[0][1]

    def open_at(self, day) -> bool:
        """Whether the exposure is open at the end of `day`."""
        return self.opened_day <= day and (self.closed_day is None or self.closed_day > day)


class State:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Everything the service knows after one `/_test/reset` and the events since."""

    def __init__(self, reset: dict):
        self.reset_body = reset
        self.day = 0
        self.version = 0                  # events applied
        self.floor = 0                    # the first day the past can be read from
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
        self.exposures = {}               # deployment id -> {advisory id -> Exposure}, open now
        self.log = []                     # every exposure ever opened
        self.running = {}                 # package key -> ids of deployments that run it
        self.plans = {}                   # day -> plan record
        self.responses = {}               # (caller, idempotency key) -> stored response
        self._cover = {}
        self._tops = {}                   # (deployment id, scan index) -> via of that scan
        self._days = {}                   # past day -> the exposures open at its end, sorted
        self._totals = {}                 # past day -> the summary of its end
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
            self.exposures[deployment.deployment_id] = {}
            self.team_deployments[deployment.team_id].append(deployment.deployment_id)
        self.deployment_ids = sorted(self.deployments)
        for ids in self.team_deployments.values():
            ids.sort()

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
        """The ids of the known advisories of a package that a version key is inside."""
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

    def via_of(self, deployment, as_of=None) -> dict:
        """`tops_of` what a deployment runs now, or as of the end of `as_of`."""
        if as_of is None:
            if deployment.via is None:
                deployment.via = self.tops_of(deployment.packages)
            return deployment.via
        scan = deployment.scan_at(as_of)
        if scan is None:
            return {}
        key = (deployment.deployment_id, scan)
        found = self._tops.get(key)
        if found is None:
            if len(self._tops) > 20000:
                self._tops.clear()
            found = self._tops[key] = self.tops_of(deployment.scan_sets[scan])
        return found

    def exposure_record(self, exposure, as_of=None) -> dict:
        """One open exposure as the API shows it now, or as of the end of `as_of`."""
        advisory = self.advisories[exposure.advisory_id]
        deployment = self.deployments[exposure.deployment_id]
        if as_of is None:
            day, version = self.day, exposure.version
        else:
            day, version = as_of, exposure.version_at(as_of)
        return {"deployment_id": exposure.deployment_id, "advisory_id": exposure.advisory_id,
                "ecosystem": advisory.ecosystem, "package": advisory.package,
                "version": version, "via": self.via_of(deployment, as_of).get(advisory.key, []),
                "opened_day": exposure.opened_day, "fix_by": exposure.fix_by,
                "exploited": advisory.exploited_by(day), "overdue": day > exposure.fix_by}

    def open_at(self, day: int) -> list:
        """The exposures open at the end of a past `day`, in (deployment id, advisory id)
        order."""
        found = self._days.get(day)
        if found is not None:
            return found
        rows = sorted((e for e in self.log if e.open_at(day)),
                      key=lambda e: (e.deployment_id, e.advisory_id))
        if day < self.day:              # the past does not change; today still may
            if len(self._days) >= CACHED_DAYS:
                self._days.pop(next(iter(self._days)))
            self._days[day] = rows
        return rows

    def summary(self, as_of=None) -> dict:
        """The fleet as of the highest accepted day, or of the end of `as_of` (stage 1,
        section 11)."""
        past = as_of is not None and as_of < self.day
        if past:
            day = as_of
            found = self._totals.get(day)
            if found is not None:
                return found
            exposures = self.open_at(day)
        else:
            as_of = day = self.day
            exposures = (e for found in self.exposures.values() for e in found.values())
        opened = overdue = exploited_open = risk = 0
        for exposure in exposures:
            advisory = self.advisories[exposure.advisory_id]
            deployment = self.deployments[exposure.deployment_id]
            criticality = deployment.settings_at(day)[0] if past else deployment.criticality
            exploited = advisory.exploited_by(day)
            late = day > exposure.fix_by
            opened += 1
            overdue += late
            exploited_open += exploited
            risk += rules.weight(criticality, advisory.severity, exploited, late)
        total = {"day": as_of, "open_exposures": opened, "overdue": overdue,
                 "exploited_open": exploited_open, "risk": risk}
        if past:
            if len(self._totals) >= 4 * CACHED_DAYS:
                self._totals.clear()
            self._totals[day] = total
        return total

    # ---- changing -----------------------------------------------------------------------

    def apply(self, event: dict):
        """Apply one accepted event."""
        getattr(self, "_on_" + event["t"])(event)
        self.version += 1
        day = event.get("day")
        if day is not None and day > self.day:
            self.day = day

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

    def _open(self, deployment_id, advisory, day, text):
        exposure = Exposure(deployment_id, advisory.advisory_id, day,
                            rules.fix_by(day, advisory.severity), text)
        self.exposures[deployment_id][advisory.advisory_id] = exposure
        self.log.append(exposure)

    def _on_advisory(self, event):
        advisory = Advisory(event["advisory"], event["day"])
        self.advisories[advisory.advisory_id] = advisory
        self.by_package.setdefault(advisory.key, []).append(advisory)
        self._cover.pop(advisory.key, None)
        for deployment_id in self.running.get(advisory.key, ()):
            version, text = self.deployments[deployment_id].packages[advisory.key]
            if advisory.covers(version):
                self._open(deployment_id, advisory, event["day"], text)

    def _on_exploited(self, event):
        self.advisories[event["advisory_id"]].exploited_day = event["day"]

    def _on_scan(self, event):
        deployment = self.deployments[event["deployment_id"]]
        day = event["day"]
        packages = {}
        for name, text in event["packages"].items():
            ecosystem, package = split_key(name)
            key = package_key(ecosystem, package)
            packages[key] = (versions.order_key(ecosystem, text), text)
        for key in deployment.packages.keys() - packages.keys():
            self.running[key].discard(deployment.deployment_id)
        for key in packages.keys() - deployment.packages.keys():
            self.running.setdefault(key, set()).add(deployment.deployment_id)
        deployment.packages = packages
        deployment.last_scan_day = day
        deployment.via = None
        deployment.scan_days.append(day)
        deployment.scan_sets.append(packages)
        holding = {}
        for key, (version, text) in packages.items():
            for advisory in self.by_package.get(key, ()):
                if advisory.covers(version):
                    holding[advisory.advisory_id] = (advisory, text)
        exposures = self.exposures[deployment.deployment_id]
        for advisory_id in [a for a in exposures if a not in holding]:
            exposures.pop(advisory_id).closed_day = day
        for advisory_id, (advisory, text) in holding.items():
            found = exposures.get(advisory_id)
            if found is None:
                self._open(deployment.deployment_id, advisory, day, text)
            elif found.version != text:
                found.versions.append((day, text))

    def _on_change(self, event):
        self.deployments[event["deployment_id"]].change(
            event["day"], event.get("criticality"), event.get("windows"))

    def _on_token(self, event):
        caller = ("team", event["team_id"]) if "team_id" in event else (event["role"],)
        self._give(caller, event["token"])

    def _on_plan(self, event):
        self.plans[event["day"]] = {"day": event["day"], "slots": event["slots"],
                                    "upgrades": event["upgrades"]}
