"""Build report/VulnKB_Final_Report.pdf. Needs: pip install typst"""
from pathlib import Path
import typst, runpy
here = Path(__file__).resolve().parent
runpy.run_path(str(here / "figures.py"))
typst.compile(str(here / "report.typ"), output=str(here / "VulnKB_Final_Report.pdf"), root=str(here.parent))
print("wrote", here / "VulnKB_Final_Report.pdf")
