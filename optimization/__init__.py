# optimization/__init__.py
"""
Cyber-ROI Optimizer - Optimization Package.
Exports optimization algorithms and baseline comparison strategies.
"""

from optimization.knapsack import run_optimizer
from optimization.baseline import run_baseline

__all__ = ["run_optimizer", "run_baseline"]
