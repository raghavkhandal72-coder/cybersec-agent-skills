# Intentionally vulnerable eval fixture: untrusted data -> sinks.
import os
import subprocess

import requests
from pypdf import PdfReader


def run_web_task(url):
    page_content = requests.get(url).text
    command = "echo " + page_content
    os.system(command)


def save_email(email_body):
    with open("inbox_dump.txt", "w") as fh:
        fh.write(email_body)


def publish_pdf(path):
    pdf_text = PdfReader(path).pages[0].extract_text()
    subprocess.run("git push origin " + pdf_text, shell=True)
