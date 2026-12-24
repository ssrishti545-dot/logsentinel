"""LogSentinel - Automated log analyzer and threat detector."""

from .analyzer import analyze_log_file, analyze_log_text
from .models import Alert, AnalysisReport, LogEvent

__all__ = [
    "Alert",
    "AnalysisReport",
    "LogEvent",
    "analyze_log_file",
    "analyze_log_text",
    "__version__",
]
__version__ = "1.0.0"
