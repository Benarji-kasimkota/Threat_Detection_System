"""HomeGuard attack simulator — synthetic virtual home network (contract §7)."""

from simulation.controller import SimulationController
from simulation.scenarios import build_all as build_scenarios

__all__ = ["SimulationController", "build_scenarios"]
