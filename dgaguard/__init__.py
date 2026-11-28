"""DGA-Guard: machine-learning detection of algorithmically generated (DGA) domains."""

__version__ = "1.0.0"

# Precaution: load PyTorch's OpenMP runtime before scikit-learn's, a common
# source of conflicts on Windows when both libraries run in one process.
import torch  # noqa: E402,F401
