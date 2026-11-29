import logging
import uuid
from itertools import islice, zip_longest

import numpy


def get_logger(debug=False):
    logger = logging.getLogger("cicflowmeter")
    if not logger.hasHandlers():
        logging.basicConfig()
    logger.setLevel(logging.DEBUG if debug else logging.WARNING)
    return logger


def grouper(iterable, n, max_groups=0, fillvalue=None):
    """Collect data into fixed-length chunks or blocks"""

    if max_groups > 0:
        iterable = islice(iterable, max_groups * n)

    args = [iter(iterable)] * n
    return zip_longest(*args, fillvalue=fillvalue)


def random_string():
    return uuid.uuid4().hex[:6].upper().replace("0", "X").replace("O", "Y")


def get_statistics(alist: list):
    """Summary statistics in input units; sample standard deviation."""
    values = [float(x) for x in alist]
    if not values:
        return {key: 0 for key in ("total", "max", "min", "mean", "std")}
    return {
        "total": sum(values),
        "max": max(values),
        "min": min(values),
        "mean": sum(values) / len(values),
        "std": float(numpy.std(values, ddof=1)) if len(values) > 1 else 0,
    }
