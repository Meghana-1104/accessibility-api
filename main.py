from fastapi import FastAPI
from pydantic import BaseModel
import requests
from bs4 import BeautifulSoup

app = FastAPI()

class AuditRequest(BaseModel):
    url: str

@app.post("/audit")
def audit(request: AuditRequest):

    findings = []

    try:
        html = requests.get(
            request.url,
            timeout=10
        ).text
    except Exception as e:
        return {
            "error": str(e)
        }
    soup = BeautifulSoup(html, "html.parser")

    # Missing alt
    for img in soup.find_all("img"):
        if not img.get("alt"):
            findings.append({
                "issue": "Missing Alt Text",
                "element": str(img),
                "wcag": "1.1.1"
            })

    # Missing lang
    html_tag = soup.find("html")

    if html_tag and not html_tag.get("lang"):
        findings.append({
            "issue": "Missing Language Declaration",
            "element": "<html>",
            "wcag": "3.1.1"
        })

    # Empty buttons
    for button in soup.find_all("button"):
        if not button.get_text(strip=True):
            findings.append({
                "issue": "Button Missing Accessible Name",
                "element": str(button),
                "wcag": "4.1.2"
            })

    # Empty links
    for link in soup.find_all("a"):
        if not link.get_text(strip=True):
            findings.append({
                "issue": "Link Missing Accessible Name",
                "element": str(link),
                "wcag": "2.4.4"
            })

    return {
        "findings": findings,
        "count": len(findings)
    }