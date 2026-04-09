from pathlib import Path
import sys

PACKAGE_ROOT = Path(__file__).resolve().parent
PARENT = PACKAGE_ROOT.parent
if str(PARENT) not in sys.path:
    sys.path.insert(0, str(PARENT))

from COMP4895TestProgram.tester import main

if __name__ == '__main__':
    raise SystemExit(main())
