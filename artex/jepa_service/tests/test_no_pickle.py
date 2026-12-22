"""The package never unpickles. People load checkpoints they did not train,
so no code path may turn a file into code: this reads the sources and needs
neither PyTorch nor a checkpoint."""

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "jepa_service"
MODULES = {"pickle", "cPickle", "_pickle", "dill", "cloudpickle", "joblib", "marshal", "shelve"}
# torch.load and torch.save are pickle underneath, numpy.load can be.
CALLS = {("torch", "load"), ("torch", "save"), ("np", "load"), ("numpy", "load")}


def test_no_pickle_in_the_package():
    files = sorted(SRC.glob("*.py"))
    assert {"model.py", "train.py", "serve.py", "fetch_weights.py"} <= {p.name for p in files}
    found = []
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                bad = [a.name for a in node.names if a.name.split(".")[0] in MODULES]
            elif isinstance(node, ast.ImportFrom):
                module = (node.module or "").split(".")[0]
                bad = [module] if module in MODULES else [f"{module}.{a.name}" for a in node.names if (module, a.name) in CALLS]
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                bad = [f"{node.value.id}.{node.attr}"] if (node.value.id, node.attr) in CALLS else []
            else:
                continue
            found += [f"{path.name}:{node.lineno} {name}" for name in bad]
    assert found == []
