import os
import sys
from pathlib import Path


def get_reports_dir():
    """
    Return PQRA's report directory.

    Frozen Windows application:
        %LOCALAPPDATA%\\PQRA\\reports

    Development/source execution:
        ./reports
    """
    if getattr(sys, "frozen", False):
        if sys.platform == "win32":
            base = Path(
                os.environ.get(
                    "LOCALAPPDATA",
                    str(Path.home() / "AppData" / "Local")
                )
            )
            reports_dir = base / "PQRA" / "reports"

        elif sys.platform == "darwin":
            reports_dir = (
                Path.home()
                / "Library"
                / "Application Support"
                / "PQRA"
                / "reports"
            )

        else:
            base = Path(
                os.environ.get(
                    "XDG_DATA_HOME",
                    str(Path.home() / ".local" / "share")
                )
            )
            reports_dir = base / "pqra" / "reports"

    else:
        reports_dir = Path("reports")

    reports_dir.mkdir(parents=True, exist_ok=True)
    return reports_dir
