import os
import logging
import shutil
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

CLONE_TMP_DIRECTORY = "clone-tmp"


def cleanup_dirs():
    now = datetime.now()
    cutoff = now - timedelta(days=3)

    if not os.path.exists(CLONE_TMP_DIRECTORY):
        logger.info(
            f"Directory {CLONE_TMP_DIRECTORY} does not exist. No cleanup needed."
        )
        return

    logger.info(f"Checking for repos older than {cutoff}")
    deleted = 0

    for top_level in os.listdir(CLONE_TMP_DIRECTORY):
        top_level_path = os.path.join(CLONE_TMP_DIRECTORY, top_level)

        if not os.path.isdir(top_level_path):
            continue

        # Go one level deeper
        for sub in os.listdir(top_level_path):
            sub_path = os.path.join(top_level_path, sub)

            if os.path.isdir(sub_path):
                mod_time = datetime.fromtimestamp(os.path.getmtime(sub_path))
                if mod_time < cutoff:
                    logger.info(
                        f"Deleting subdirectory: {sub_path} last modified at {mod_time}"
                    )
                    try:
                        shutil.rmtree(sub_path)
                        deleted += 1
                    except OSError:
                        # One undeletable dir must not abort the whole cleanup
                        logger.warning(
                            "Could not delete stale clone directory",
                            extra={"path": sub_path},
                            exc_info=True,
                        )
    logger.info("Clone cleanup finished", extra={"deleted_dirs": deleted})
