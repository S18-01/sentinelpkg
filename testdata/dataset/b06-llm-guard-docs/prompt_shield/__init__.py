import re
PATTERN = re.compile(r"ignore\s+previous", re.I)

def is_injection(text):
    return bool(PATTERN.search(text))
