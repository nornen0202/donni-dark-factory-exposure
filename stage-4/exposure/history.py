"""A deployment's exposures, followed moment by moment.

A deployment is exposed to an advisory exactly while it runs the advisory's package at a version
inside the ranges the advisory has (stage 1, rule 2, by moment). A `Tracker` follows one
deployment: it is told each scan and each change of an advisory in moment order, and opens and
closes the exposures that follow. The live service feeds its trackers as requests arrive; a late
scan, which belongs in the past, has its deployment's tracker worked out again by `replay`.
"""
from . import rules
from .model import Exposure


class Tracker:
    """The exposures of one deployment: those open and every one that has been."""
    __slots__ = ("deployment_id", "by_package", "running", "held", "made")

    def __init__(self, deployment_id, by_package):
        self.deployment_id = deployment_id
        self.by_package = by_package      # package key -> its published advisories
        self.running = {}                 # package key -> (version key, text) of the last scan
        self.held = {}                    # advisory id -> the Exposure open now
        self.made = []                    # every Exposure, in the order they opened

    def scanned(self, day, packages, ranges):
        """A scan, reporting `packages`, at a moment on `day`. `ranges(advisory)` gives what
        each advisory covers at that moment. Only the packages whose version changed can change
        what the deployment is exposed to: the rest was settled at the moments before."""
        before, self.running = self.running, packages
        for key in before.keys() | packages.keys():
            old, new = before.get(key), packages.get(key)
            if old is None or new is None or old[0] != new[0]:
                for advisory in self.by_package.get(key, ()):
                    self.revised(advisory, day, ranges(advisory))

    def revised(self, advisory, day, ranges):
        """The advisory has `ranges` (None: none) from a moment on `day`."""
        found = self.running.get(advisory.key)
        holds = found is not None and ranges is not None and \
            any(rules.in_range(found[0], lower, upper) for lower, upper in ranges)
        exposure = self.held.get(advisory.advisory_id)
        if holds and exposure is None:
            exposure = self.held[advisory.advisory_id] = Exposure(
                self.deployment_id, advisory.advisory_id, day)
            self.made.append(exposure)
        elif exposure is not None and not holds:
            exposure.closed_day = day
            del self.held[advisory.advisory_id]


def replay(state, deployment_id, scans, last_day=None):
    """The `Tracker` a deployment would have had if it had been scanned only by `scans`
    (`Scan`s in moment order), with every advisory as it was at each moment; the moments after
    `last_day` are left out."""
    keys = {key for scan in scans for key in scan.packages}
    moments = [(scan.day, scan.seq, scan, None) for scan in scans]
    for key in keys:
        for advisory in state.by_package.get(key, ()):
            moments.extend((day, seq, None, (advisory, ranges))
                           for (day, seq), ranges in advisory.revisions())
    moments.sort(key=lambda moment: moment[:2])
    tracker = Tracker(deployment_id, state.by_package)
    for day, seq, scan, change in moments:
        if last_day is not None and day > last_day:
            break
        if scan is not None:
            tracker.scanned(day, scan.packages,
                            lambda advisory, at=(day, seq): advisory.ranges_at(at))
        else:
            tracker.revised(change[0], day, change[1])
    return tracker
