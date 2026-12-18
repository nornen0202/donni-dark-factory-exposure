"""The service's world: teams, deployments, releases, advisories, exposures, plans.

`State.apply` is the only way the world changes. Every accepted request becomes one event
(a plain dict); the live service and the restart/import replay both apply the same events,
so what is restored is exactly what was answered. Events written by the stage-1 service name
no ecosystem: their packages are in `plain`.

A package is named `"<ecosystem>/<name>"` inside the service ("package key"). A version is
its sort key from `versions.order_key`; the text it was written with is kept beside it.
"""
import bisect

from . import rules, versions

PLAIN = "plain"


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

    def record(self) -> dict:
        """The advisory as the API shows it."""
        return {"advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
                "package": self.package, "ranges": self.raw_ranges,
                "severity": self.severity, "likelihood": self.likelihood,
                "published_day": self.published_day, "exploited_day": self.exploited_day}


class Deployment:
    """A deployment: its fixed identity, its changeable settings and what it runs."""
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_set",
                 "packages", "last_scan_day", "freezes")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.set_windows(windows)
        self.packages = {}            # package key -> (version key, version text as scanned)
        self.last_scan_day = None
        self.freezes = []             # [(from, until)]

    def set_windows(self, windows):
        """Change the maintenance windows."""
        self.windows = list(windows)
        self.window_set = frozenset(windows)

    def frozen(self, day: int) -> bool:
        """Whether a freeze covers `day`."""
        return any(start <= day <= end for start, end in self.freezes)

    def patchable(self, day: int) -> bool:
        """Whether a plan of `day` may upgrade this deployment."""
        return day % 7 in self.window_set and not self.frozen(day)

    def record(self) -> dict:
        """The deployment as the API shows it."""
        listed = sorted((split_key(key), text) for key, (_, text) in self.packages.items())
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": [{"ecosystem": eco, "package": name, "version": text}
                             for (eco, name), text in listed],
                "last_scan_day": self.last_scan_day}

    def next_window_gap(self, day: int) -> int:
        """Days from `day` to the next day (1..7) of one of the deployment's windows."""
        for gap in range(1, 8):
            if (day + gap) % 7 in self.window_set:
                return gap
        raise ValueError("a deployment has at least one window")


class Exposure:  # pylint: disable=too-few-public-methods
    """One deployment exposed to one advisory; the fix-by day never changes."""
    __slots__ = ("opened_day", "fix_by", "version")

    def __init__(self, opened_day, fix_by, version):
        self.opened_day = opened_day
        self.fix_by = fix_by
        self.version = version        # the text of the latest scan


class State:  # pylint: disable=too-many-instance-attributes
    """Everything the service knows after one `/_test/reset` and the events since."""

    def __init__(self, reset: dict):
        self.reset_body = reset
        self.day = 0
        self.callers = {}                 # token -> ("feed",) / ("scanner",) / ("ops",) / ("team", id)
        self.tokens_ever = set()
        self.current_token = {}           # caller -> its present token
        self.deployments = {}
        self.deployment_ids = []          # sorted
        self.team_deployments = {}        # team id -> sorted deployment ids
        self.releases = {}                # package key -> sorted version keys released
        self.release_text = {}            # package key -> {version key: text as released}
        self.yanked = {}                  # package key -> version keys yanked
        self.targets = {}                 # package key -> sorted version keys released, not yanked
        self.advisories = {}
        self.by_package = {}              # package key -> advisories in publication order
        self.exposures = {}               # deployment id -> {advisory id -> Exposure}
        self.running = {}                 # package key -> ids of deployments that run it
        self.plans = {}                   # day -> plan record
        self.responses = {}               # (caller, idempotency key) -> stored response
        self._cover = {}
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

    def cover(self, key: str, version):
        """The ids of the known advisories of a package that a version key is inside."""
        cache = self._cover.setdefault(key, {})
        found = cache.get(version)
        if found is None:
            found = frozenset(a.advisory_id for a in self.by_package.get(key, ())
                              if a.covers(version))
            cache[version] = found
        return found

    def exposure_record(self, deployment_id: str, advisory_id: str) -> dict:
        """One open exposure as the API shows it."""
        exposure = self.exposures[deployment_id][advisory_id]
        advisory = self.advisories[advisory_id]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": advisory.ecosystem, "package": advisory.package,
                "version": exposure.version, "opened_day": exposure.opened_day,
                "fix_by": exposure.fix_by, "exploited": advisory.exploited_day is not None,
                "overdue": self.day > exposure.fix_by}

    def summary(self) -> dict:
        """The fleet as of the highest accepted day (stage 1, section 11)."""
        day = self.day
        opened = overdue = exploited_open = risk = 0
        for deployment_id, exposures in self.exposures.items():
            if not exposures:
                continue
            criticality = self.deployments[deployment_id].criticality
            for advisory_id, exposure in exposures.items():
                advisory = self.advisories[advisory_id]
                exploited = advisory.exploited_day is not None
                late = day > exposure.fix_by
                opened += 1
                overdue += late
                exploited_open += exploited
                risk += rules.weight(criticality, advisory.severity,
                                     exploited and advisory.exploited_day <= day, late)
        return {"day": day, "open_exposures": opened, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}

    # ---- changing -----------------------------------------------------------------------

    def apply(self, event: dict):
        """Apply one accepted event."""
        getattr(self, "_on_" + event["t"])(event)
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

    def _on_yank(self, event):
        ecosystem = event.get("ecosystem", PLAIN)
        key = package_key(ecosystem, event["package"])
        version = versions.order_key(ecosystem, event["version"])
        self.yanked.setdefault(key, set()).add(version)
        targets = self.targets[key]
        del targets[bisect.bisect_left(targets, version)]

    def _on_freeze(self, event):
        self.deployments[event["deployment_id"]].freezes.append((event["from"], event["until"]))

    def _on_advisory(self, event):
        advisory = Advisory(event["advisory"], event["day"])
        self.advisories[advisory.advisory_id] = advisory
        self.by_package.setdefault(advisory.key, []).append(advisory)
        self._cover.pop(advisory.key, None)
        for deployment_id in self.running.get(advisory.key, ()):
            version, text = self.deployments[deployment_id].packages[advisory.key]
            if advisory.covers(version):
                self.exposures[deployment_id][advisory.advisory_id] = Exposure(
                    event["day"], rules.fix_by(event["day"], advisory.severity), text)

    def _on_exploited(self, event):
        self.advisories[event["advisory_id"]].exploited_day = event["day"]

    def _on_scan(self, event):
        deployment = self.deployments[event["deployment_id"]]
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
        deployment.last_scan_day = event["day"]
        holding = {}
        for key, (version, text) in packages.items():
            for advisory in self.by_package.get(key, ()):
                if advisory.covers(version):
                    holding[advisory.advisory_id] = (advisory, text)
        exposures = self.exposures[deployment.deployment_id]
        for advisory_id in [a for a in exposures if a not in holding]:
            del exposures[advisory_id]
        for advisory_id, (advisory, text) in holding.items():
            found = exposures.get(advisory_id)
            if found is None:
                exposures[advisory_id] = Exposure(
                    event["day"], rules.fix_by(event["day"], advisory.severity), text)
            else:
                found.version = text

    def _on_change(self, event):
        deployment = self.deployments[event["deployment_id"]]
        if "criticality" in event:
            deployment.criticality = event["criticality"]
        if "windows" in event:
            deployment.set_windows(event["windows"])

    def _on_token(self, event):
        caller = ("team", event["team_id"]) if "team_id" in event else (event["role"],)
        self._give(caller, event["token"])

    def _on_plan(self, event):
        self.plans[event["day"]] = {"day": event["day"], "slots": event["slots"],
                                    "upgrades": event["upgrades"]}
