"""PythonAnywhere WSGI configuration template for PawAdopt Flask.

Paste this content into the WSGI configuration file linked in your
PythonAnywhere **Web** tab (replace YOUR_USERNAME with your actual username).
"""

import os
import sys

# 1. Add your project directory to sys.path
PROJECT_HOME = "/home/YOUR_USERNAME/pawadopt_flask"
if PROJECT_HOME not in sys.path:
    sys.path.insert(0, PROJECT_HOME)

# 2. Load environment variables (SECRET_KEY, DATABASE_URL, etc.)
from dotenv import load_dotenv
load_dotenv(os.path.join(PROJECT_HOME, ".env"))

# 3. Ensure production flags
os.environ.setdefault("FLASK_DEBUG", "0")

# 4. Expose the Flask app as `application` (required by PythonAnywhere WSGI)
from app import app as application  # noqa: E402, F401
