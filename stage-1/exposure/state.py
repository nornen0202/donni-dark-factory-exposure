"""The service's world: teams, deployments, releases, advisories, exposures, plans.

`State.apply` is the only way the world changes. Every accepted request becomes one event
(a plain dict); the live service and the restart/import replay both apply the same events,
so what is restored is exactly what was answered.
"""
import bisect

from . import rules


class Advisory:
    """A published advisory with its ranges parsed once."""
    __slots__ = ("advisory_id", "package", "raw_ranges", "ranges", "severity", "likelihood",
                 "published_day", "exploited_day")

    def __init__(self, advisory_id, package, raw_ranges, severity, likelihood, published_day):
        self.advisory_id = advisory_id
        self.package = package
        self.raw_ranges = raw_ranges
        self.ranges = [(rules.parse_version(r["introduced"]), rules.parse_version(r["fixed"]))
                       for r in raw_ranges]
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = None

    def covers(self, version) -> bool:
        """Whether a parsed version lies inside one of the advisory's ranges."""
        return any(rules.in_range(version, lower, upper) for lower, upper in self.ranges)

    def record(self) -> dict:
        """The advisory as the API shows it."""
        return {"advisory_id": self.advisory_id, "package": self.package,
                "ranges": self.raw_ranges, "severity": self.severity,
                "likelihood": self.likelihood, "published_day": self.published_day,
                "exploited_day": self.exploited_day}


class Deployment:
    """A deployment: its fixed identity, its changeable settings and what it runs."""
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_set",
                 "packages", "last_scan_day")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.set_windows(windows)
        self.packages = {}            # package name -> parsed version it runs
        self.last_scan_day = None

    def set_windows(self, windows):
        """Change the maintenance windows."""
        self.windows = list(windows)
        self.window_set = frozenset(windows)

    def record(self) -> dict:
        """The deployment as the API shows it."""
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": [{"package": name, "version": rules.format_version(version)}
                             for name, version in sorted(self.packages.items())],
                "last_scan_day": self.last_scan_day}

    def next_window_gap(self, day: int) -> int:
        """Days from `day` to the next day (1..7) on which the deployment may be patched."""
        for gap in range(1, 8):
            if (day + gap) % 7 in self.window_set:
                return gap
        raise ValueError("a deployment has at least one window")


class Exposure:
    """One deployment exposed to one advisory; the fix-by day never changes."""
    __slots__ = ("opened_day", "fix_by", "version")

    def __init__(self, opened_day, fix_by, version):
        self.opened_day = opened_day
        self.fix_by = fix_by
        self.version = version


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
        self.releases = {}                # package -> sorted list of parsed versions
        self.advisories = {}
        self.by_package = {}              # package -> advisories in publication order
        self.exposures = {}               # deployment id -> {advisory id -> Exposure}
        self.running = {}                 # package -> ids of deployments that run it
        self.plans = {}                   # day -> plan record
        self.responses = {}               # (caller key, idempotency key) -> stored response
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

    def cover(self, package: str, version):
        """The ids of the known advisories of `package` that a parsed `version` is inside."""
        cache = self._cover.setdefault(package, {})
        found = cache.get(version)
        if found is None:
            found = frozenset(a.advisory_id for a in self.by_package.get(package, ())
                              if a.covers(version))
            cache[version] = found
        return found

    def exposure_record(self, deployment_id: str, advisory_id: str) -> dict:
        """One open exposure as the API shows it."""
        exposure = self.exposures[deployment_id][advisory_id]
        advisory = self.advisories[advisory_id]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "package": advisory.package, "version": rules.format_version(exposure.version),
                "opened_day": exposure.opened_day, "fix_by": exposure.fix_by,
                "exploited": advisory.exploited_day is not None,
                "overdue": self.day > exposure.fix_by}

    def summary(self) -> dict:
        """The fleet as of the highest accepted day (section 11)."""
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
        bisect.insort(self.releases.setdefault(event["package"], []),
                      rules.parse_version(event["version"]))

    def _on_advisory(self, event):
        data = event["advisory"]
        advisory = Advisory(data["advisory_id"], data["package"], data["ranges"],
                            data["severity"], data["likelihood"], event["day"])
        self.advisories[advisory.advisory_id] = advisory
        self.by_package.setdefault(advisory.package, []).append(advisory)
        self._cover.pop(advisory.package, None)
        for deployment_id in self.running.get(advisory.package, ()):
            version = self.deployments[deployment_id].packages[advisory.package]
            if advisory.covers(version):
                self.exposures[deployment_id][advisory.advisory_id] = Exposure(
                    event["day"], rules.fix_by(event["day"], advisory.severity), version)

    def _on_exploited(self, event):
        self.advisories[event["advisory_id"]].exploited_day = event["day"]

    def _on_scan(self, event):
        deployment = self.deployments[event["deployment_id"]]
        packages = {name: rules.parse_version(text) for name, text in event["packages"].items()}
        for name in deployment.packages.keys() - packages.keys():
            self.running[name].discard(deployment.deployment_id)
        for name in packages.keys() - deployment.packages.keys():
            self.running.setdefault(name, set()).add(deployment.deployment_id)
        deployment.packages = packages
        deployment.last_scan_day = event["day"]
        holding = {}
        for name, version in packages.items():
            for advisory in self.by_package.get(name, ()):
                if advisory.covers(version):
                    holding[advisory.advisory_id] = (advisory, version)
        exposures = self.exposures[deployment.deployment_id]
        for advisory_id in [a for a in exposures if a not in holding]:
            del exposures[advisory_id]
        for advisory_id, (advisory, version) in holding.items():
            found = exposures.get(advisory_id)
            if found is None:
                exposures[advisory_id] = Exposure(
                    event["day"], rules.fix_by(event["day"], advisory.severity), version)
            else:
                found.version = version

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
