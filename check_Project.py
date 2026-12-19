
from pathlib import Path
import importlib

ROOT = Path(__file__).resolve().parent

print("\n===== PROJECT ROOT =====")
print(ROOT)

print("\n===== NESTED PROJECT =====")
nested = ROOT / "UAS_Project"
print("Exists:", nested.exists())

if nested.exists():
    for item in nested.iterdir():
        print(item.name)

print("\n===== DATABASE MODULE =====")
try:
    module = importlib.import_module("app.database.jobs")
    print("Available names:")
    for name in dir(module):
        if not name.startswith("_"):
            print(" -", name)
    print("JobRepository exists:", hasattr(module, "JobRepository"))
except Exception as error:
    print("Import error:", repr(error))

print("\n===== WINDOWS ADAPTER =====")
try:
    module = importlib.import_module("app.adapters.windows")
    print("Available names:")
    for name in dir(module):
        if not name.startswith("_"):
            print(" -", name)
    print(
        "WindowsSecurityAdapter exists:",
        hasattr(module, "WindowsSecurityAdapter")
    )
except Exception as error:
    print("Import error:", repr(error))

print("\n===== PSUTIL =====")
try:
    import psutil # type: ignore
    print("Installed:", psutil.__version__)
except ImportError:
    print("Not installed")

print("\n===== DIAGNOSTIC COMPLETE =====")
