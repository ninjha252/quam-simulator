"""Documentation configuration."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import quam

project = "Quantum Augmented Microgrid (QuAM) Simulator"
author = "Nitin Jha, Prateek Paudel and Abhishek Parakh"
copyright = "Nitin Jha, Prateek Paudel and Abhishek Parakh"
release = quam.__version__
version = release
extensions = ["sphinx.ext.autodoc", "sphinx.ext.napoleon"]
root_doc = "index"
source_suffix = {".rst": "restructuredtext"}
exclude_patterns = ["_build", "examples", "NETWORK_ARCHITECTURE.md"]
html_theme = "sphinx_rtd_theme"
html_static_path = ["_static"]
html_css_files = ["custom.css"]
html_theme_options = {"navigation_depth": 3}
autodoc_member_order = "bysource"
autodoc_typehints = "signature"


def signature_reference(app, what, name, obj, options, lines):
    """Keep generated API entries focused on signatures and the curated guide."""
    lines.clear()


def setup(app):
    app.connect("autodoc-process-docstring", signature_reference, priority=900)
