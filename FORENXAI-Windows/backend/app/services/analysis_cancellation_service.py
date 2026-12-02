"""Coordinate cooperative cancellation for active forensic analyses."""
import threading


class AnalysisCancelled(Exception):
    """Raised when an investigator asks to stop the active analysis."""


_guard = threading.Lock()
_active_analyses = {}


def register_analysis(case_id):
    event = threading.Event()
    with _guard:
        _active_analyses[case_id] = event
    return event


def request_analysis_cancellation(case_id):
    with _guard:
        event = _active_analyses.get(case_id)
        if event is None:
            return False
        event.set()
        return True


def unregister_analysis(case_id, event):
    with _guard:
        if _active_analyses.get(case_id) is event:
            del _active_analyses[case_id]


def raise_if_analysis_cancelled(event):
    if event is not None and event.is_set():
        raise AnalysisCancelled("Analysis cancelled by investigator.")
