"""Extend each upstream AArch64 language without editing ghidra-native."""

from pathlib import Path
import subprocess
import sys


compiler, processor = sys.argv[1:3]
wrapper = Path(__file__).with_name("AARCH64_poe2.slaspec")
languages = Path(processor).resolve() / "data" / "languages"
specs = sorted(languages.glob("*.slaspec"))
if not specs:
    sys.exit(f"No AArch64 specifications found in {languages}")
for spec in specs:
    subprocess.run([compiler, f"-DBASE_SPEC={spec.as_posix()}", str(wrapper),
                    str(spec.with_suffix(".sla"))], check=True)

if len(sys.argv) == 4:
    Path(sys.argv[3]).touch()  # Meson build stamp
