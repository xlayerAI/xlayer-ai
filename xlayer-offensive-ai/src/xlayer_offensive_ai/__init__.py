"""XLayer Offensive AI control-plane research package."""

from .domain import Event, EventKind, Observation, ScopePolicy, Target
from .orchestrator import Coordinator
from .scope import ScopeDecision, ScopeEngine

__all__ = [
    "Coordinator",
    "Event",
    "EventKind",
    "Observation",
    "ScopeDecision",
    "ScopeEngine",
    "ScopePolicy",
    "Target",
]

__version__ = "0.2.0"
