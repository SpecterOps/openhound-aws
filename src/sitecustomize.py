"""Process the copied virtualenv's .pth files in the distroless images."""
import os
import site

# PYTHONPATH entries are normally added without processing their .pth files.
for path in os.environ.get("PYTHONPATH", "").split(os.pathsep):
    if path and os.path.basename(path) == "site-packages":
        site.addsitedir(path)
