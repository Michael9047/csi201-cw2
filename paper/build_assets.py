"""Refresh the report from one validation folder. See HANDOFF.md."""
from pathlib import Path
import runpy

if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).resolve().parents[1]/'vm'/'report_data.py'),run_name='__main__')
