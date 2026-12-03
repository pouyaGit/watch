import os

from fastapi.templating import Jinja2Templates

from backend.tasks_registry import PROJECT_ROOT
from backend.targets import as_wildcard
from backend.timefmt import fa_date, fa_datetime

TEMPLATES_DIR = os.path.join(PROJECT_ROOT, "web", "templates")
templates = Jinja2Templates(directory=TEMPLATES_DIR)
templates.env.filters.update(
    fa_date=fa_date, fa_datetime=fa_datetime, wildcard=as_wildcard
)
