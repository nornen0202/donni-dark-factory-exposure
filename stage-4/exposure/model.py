"""What the service keeps about advisories, deployments, scans and exposures.

Time here is a **moment**: `(day, seq)`, the day a request carries and the order in which the
service accepted it. Requests are ordered by their moments (stage 4, "Exposures over time"). A
request is never accepted for a day before the highest accepted one, except a scan, which may
lag; everything else therefore arrives in moment order, and only a late scan is put into the
past.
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


class Advisory:  # pylint: disable=too-many-instance-attributes
    """An advisory: what it was published with, how it was revised, whether it was exploited.

    `ranges` and `severity` are the present ones; the earlier ones are kept with the moment each
    began, so what the advisory covered at any moment can be worked out again."""
    __slots__ = ("advisory_id", "ecosystem", "package", "key", "raw_ranges", "ranges",
                 "severity", "likelihood", "published_day", "exploited_day", "exploited_seq",
                 "amended_day", "withdrawn_day", "gone", "_moments", "_ranges", "_days",
                 "_severities")

    def __init__(self, data, published_day, seq):
        self.advisory_id = data["advisory_id"]
        self.ecosystem = data.get("ecosystem", PLAIN)
        self.package = data["package"]
        self.key = package_key(self.ecosystem, self.package)
        self.likelihood = data["likelihood"]
        self.published_day = published_day
        self.exploited_day = None         # the day exploitation began, once the feed says so
        self.exploited_seq = None         # when the service was told
        self.amended_day = None
        self.withdrawn_day = None
        self.gone = None                  # the moment of the withdrawal
        self._moments, self._ranges, self._days, self._severities = [], [], [], []
        self._revise(published_day, seq, data["ranges"], data["severity"])

    def _revise(self, day, seq, raw_ranges, severity):
        self.raw_ranges = raw_ranges
        self.severity = severity
        parse = lambda text: None if text is None else versions.order_key(self.ecosystem, text)
        self.ranges = [(parse(r["introduced"]), parse(r["fixed"])) for r in raw_ranges]
        self._moments.append((day, seq))
        self._ranges.append(self.ranges)
        self._days.append(day)
        self._severities.append(severity)

    def amend(self, day, seq, raw_ranges=None, severity=None):
        """A later amendment: the new values hold from this moment on."""
        self._revise(day, seq, self.raw_ranges if raw_ranges is None else raw_ranges,
                     self.severity if severity is None else severity)
        self.amended_day = day

    def withdraw(self, day, seq):
        """From this moment on, the advisory exposes nothing."""
        self.gone = (day, seq)
        self.withdrawn_day = day

    def covers(self, version) -> bool:
        """Whether a version key lies inside one of the advisory's present ranges."""
        return self.gone is None and \
            any(rules.in_range(version, lower, upper) for lower, upper in self.ranges)

    def ranges_at(self, moment):
        """The ranges the advisory has at a moment, or None before its publication and after
        its withdrawal."""
        if self.gone is not None and self.gone <= moment:
            return None
        found = bisect.bisect_right(self._moments, moment) - 1
        return self._ranges[found] if found >= 0 else None

    def revisions(self):
        """`(moment, ranges)` of each change in what the advisory covers, in order; None ranges
        for the withdrawal."""
        yield from zip(self._moments, self._ranges)
        if self.gone is not None:
            yield self.gone, None

    def severity_on(self, day) -> int:
        """The severity at the end of `day`."""
        return self._severities[max(0, bisect.bisect_right(self._days, day) - 1)]

    def exploited_by(self, day, horizon=None) -> bool:
        """Whether exploitation had begun by `day`, as far as the service knew when it had
        accepted `horizon` requests (all of them when None)."""
        return self.exploited_day is not None and self.exploited_day <= day and \
            (horizon is None or self.exploited_seq < horizon)

    def record(self) -> dict:
        """The advisory as the API shows it."""
        return {"advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
                "package": self.package, "ranges": self.raw_ranges,
                "severity": self.severity, "likelihood": self.likelihood,
                "published_day": self.published_day, "exploited_day": self.exploited_day,
                "amended_day": self.amended_day, "withdrawn_day": self.withdrawn_day}


class Scan:  # pylint: disable=too-few-public-methods
    """What one scan reported, and when the service accepted it."""
    __slots__ = ("day", "seq", "packages", "_tops")

    def __init__(self, day, seq, packages):
        self.day = day
        self.seq = seq
        self.packages = packages          # package key -> (version key, version text)
        self._tops = None

    def tops(self, state) -> dict:
        """For each package of the scan, the names of the top-level packages that bring it in
        (a requirement is a fact of a release, so this never changes)."""
        if self._tops is None:
            self._tops = state.tops_of(self.packages)
        return self._tops


class Deployment:  # pylint: disable=too-many-instance-attributes
    """A deployment: its fixed identity, its changeable settings and what it runs."""
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_set",
                 "packages", "scans", "scan_days", "freezes", "setting_days",
                 "setting_values")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.set_windows(windows)
        self.packages = {}            # package key -> (version key, version text as scanned)
        self.scans = []               # in moment order, however late each came,
        self.scan_days = []           # with the day of each
        self.freezes = []             # [(from, until)]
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

    @property
    def last_scan_day(self):
        """The highest day among the deployment's scans, None before the first."""
        return self.scans[-1].day if self.scans else None

    def scan_at(self, day, scans=None, days=None):
        """The latest scan made by the end of `day` among `scans` (the deployment's), or
        None."""
        scans = self.scans if scans is None else scans
        found = bisect.bisect_right(self.scan_days if days is None else days, day) - 1
        return scans[found] if found >= 0 else None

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
            scan = self.scans[-1] if self.scans else None
        else:
            criticality, windows = self.settings_at(as_of)
            windows = list(windows)
            scan = self.scan_at(as_of)
        packages = scan.packages if scan is not None else {}
        listed = sorted((split_key(key), text) for key, (_, text) in packages.items())
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": criticality, "windows": windows,
                "packages": [{"ecosystem": eco, "package": name, "version": text}
                             for (eco, name), text in listed],
                "last_scan_day": scan.day if scan is not None else None}

    def next_window_gap(self, day: int) -> int:
        """Days from `day` to the next day (1..7) of one of the deployment's windows."""
        for gap in range(1, 8):
            if (day + gap) % 7 in self.window_set:
                return gap
        raise ValueError("a deployment has at least one window")


class Exposure:  # pylint: disable=too-few-public-methods
    """One deployment exposed to one advisory, from the day it opened until the day it closed.
    What it shows besides (the version, `via`, the fix-by day) follows from the day it is read.
    """
    __slots__ = ("deployment_id", "advisory_id", "opened_day", "closed_day")

    def __init__(self, deployment_id, advisory_id, opened_day):
        self.deployment_id = deployment_id
        self.advisory_id = advisory_id
        self.opened_day = opened_day
        self.closed_day = None

    def open_at(self, day) -> bool:
        """Whether the exposure is open at the end of `day`."""
        return self.opened_day <= day and (self.closed_day is None or self.closed_day > day)
