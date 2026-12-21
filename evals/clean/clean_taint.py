# Clean control: untrusted data sanitized / allowlisted before sinks.
import shlex
import subprocess

import requests


def summarize(url):
    page_content = requests.get(url).text
    safe = shlex.quote(page_content[:200])
    subprocess.run(["echo", safe], check=False)
    return len(page_content)
