"""How a read sees the fleet: now, as of the end of an earlier day, or as the service knew an
earlier day at the end of a later one (stage 3 "Reading the past", stage 4 "Reading what was
known").

What a read shows of an exposure is worked out for the day read: its version and `via` are those
of the scan running then, its fix-by day follows the advisory's severity then, and acceptances,
exploitation and the deployment's criticality are those of that day.

Knowing a day at the end of a later one (`known`) leaves out the requests accepted after the first
with a later day. Those of them that can touch a past day are scans dated before it, which
arrived late, and the flags of exploits found late; so only the deployments of such scans have
their exposures worked out again, without those scans.
"""
import bisect

from . import rules
from .history import replay


class Reading:  # pylint: disable=too-many-instance-attributes
    """The fleet as one read shows it."""

    def __init__(self, state, as_of=None, known=None):
        self.state = state
        self.present = as_of is None
        self.day = state.day if as_of is None else as_of
        self.horizon = None               # the requests from this `seq` on are unknown
        self.redone = {}                  # deployment id -> (its scans, their days, its Tracker)
        if known is not None:
            self.horizon = state.unknown_from(known)
        if self.horizon is not None:
            self._redo()

    def _redo(self):
        """Work out again the deployments of scans that came after the horizon but are dated
        by the day read."""
        state = self.state
        start = bisect.bisect_left(state.late, (self.horizon,))
        for _, day, deployment_id in state.late[start:]:
            if day <= self.day and deployment_id not in self.redone:
                scans = [s for s in state.deployments[deployment_id].scans
                         if s.seq < self.horizon]
                self.redone[deployment_id] = (scans, [s.day for s in scans], replay(
                    state, deployment_id, scans, self.day))

    # ---- which exposures --------------------------------------------------------------------

    def listed(self, visible, after=None):
        """The open exposures of the deployments in `visible` (ids, sorted), in (deployment id,
        advisory id) order, from just after `after` (a pair of ids, or None)."""
        state = self.state
        after_deployment, after_advisory = after or (None, None)
        if self.present:
            for deployment_id in visible:
                if after_deployment is not None and deployment_id < after_deployment:
                    continue
                found = state.exposures[deployment_id]
                for advisory_id in sorted(found):
                    if deployment_id == after_deployment and advisory_id <= after_advisory:
                        continue
                    yield found[advisory_id]
            return
        rows = state.open_at(self.day)
        if self.redone:
            rows = [e for e in rows if e.deployment_id not in self.redone]
            rows += [e for _, _, tracker in self.redone.values() for e in tracker.made
                     if e.open_at(self.day)]
            rows.sort(key=lambda e: (e.deployment_id, e.advisory_id))
        start = 0
        if after is not None:
            start = bisect.bisect_right(rows, after,
                                        key=lambda e: (e.deployment_id, e.advisory_id))
        allowed = set(visible)
        everyone = len(allowed) == len(state.deployment_ids)
        for index in range(start, len(rows)):
            if everyone or rows[index].deployment_id in allowed:
                yield rows[index]

    # ---- what each shows --------------------------------------------------------------------

    def scan_of(self, deployment):
        """The scan the deployment was running at the end of the day read."""
        if self.present:
            return deployment.scans[-1]
        found = self.redone.get(deployment.deployment_id)
        if found is not None:
            return deployment.scan_at(self.day, found[0], found[1])
        return deployment.scan_at(self.day)

    def exploited(self, advisory) -> bool:
        """Whether the advisory is exploited on the day read, as far as it was known."""
        return advisory.exploited_by(self.day, self.horizon)

    def fix_by(self, exposure) -> int:
        """The day the exposure is to be fixed by: its opening plus what the advisory's
        severity on the day read allows."""
        advisory = self.state.advisories[exposure.advisory_id]
        return rules.fix_by(exposure.opened_day, advisory.severity_on(self.day))

    def record(self, exposure) -> dict:
        """One open exposure as the API shows it."""
        state = self.state
        advisory = state.advisories[exposure.advisory_id]
        deployment = state.deployments[exposure.deployment_id]
        scan = self.scan_of(deployment)
        accepted = state.accepted_until(exposure.deployment_id, exposure.advisory_id, self.day)
        fix_by = self.fix_by(exposure)
        return {"deployment_id": exposure.deployment_id, "advisory_id": exposure.advisory_id,
                "ecosystem": advisory.ecosystem, "package": advisory.package,
                "version": scan.packages[advisory.key][1],
                "via": scan.tops(state).get(advisory.key, []),
                "opened_day": exposure.opened_day, "fix_by": fix_by,
                "exploited": self.exploited(advisory),
                "overdue": self.day > fix_by and accepted is None,
                "accepted_until": accepted}

    def summary(self) -> dict:
        """The fleet on the day read (stage 1, section 11)."""
        state = self.state
        opened = overdue = exploited_open = risk = 0
        for exposure in self.listed(state.deployment_ids):
            advisory = state.advisories[exposure.advisory_id]
            deployment = state.deployments[exposure.deployment_id]
            criticality = deployment.criticality if self.present \
                else deployment.settings_at(self.day)[0]
            exploited = self.exploited(advisory)
            accepted = state.accepted_until(exposure.deployment_id, exposure.advisory_id,
                                            self.day) is not None
            late = self.day > self.fix_by(exposure) and not accepted
            opened += 1
            overdue += late
            exploited_open += exploited
            if not accepted:
                risk += rules.weight(criticality, advisory.severity_on(self.day), exploited,
                                     late)
        return {"day": self.day, "open_exposures": opened, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}
