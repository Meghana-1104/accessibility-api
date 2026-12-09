from fastapi import FastAPI
from pydantic import BaseModel, HttpUrl
from bs4 import BeautifulSoup
import requests
from urllib.parse import urlparse
import ipaddress
import socket
import hashlib

app = FastAPI(title="AccessAble Accessibility Scanner")


class AuditRequest(BaseModel):
    url: HttpUrl


def get_element_evidence(element):
    """Return a readable HTML snippet for the report."""
    return str(element)[:1000]


def get_referenced_text(element, soup):
    """Read text from elements referenced by aria-labelledby."""
    ids = element.get("aria-labelledby", "").split()
    texts = []

    for element_id in ids:
        referenced = soup.find(id=element_id)
        if referenced:
            texts.append(referenced.get_text(" ", strip=True))

    return " ".join(texts).strip()


def has_accessible_name(element, soup):
    """
    Basic accessible-name heuristic.
    This is not a complete implementation of
    the W3C Accessible Name and Description Computation.
    """

    # aria-labelledby
    labelled_text = get_referenced_text(element, soup)
    if labelled_text:
        return True

    # aria-label
    if element.get("aria-label", "").strip():
        return True

    # Visible or descendant text
    if element.get_text(" ", strip=True):
        return True

    # Image alternative text inside links/buttons
    for img in element.find_all("img"):
        if img.get("alt", "").strip():
            return True

    # Title fallback
    if element.get("title", "").strip():
        return True

    # Input button value
    if element.name == "input":
        if element.get("value", "").strip():
            return True

    return False


def has_form_label(field, soup):
    """Check common ways a form field can have a label."""

    field_id = field.get("id")

    # Associated label using for="..."
    if field_id:
        label = soup.find("label", attrs={"for": field_id})
        if label and label.get_text(" ", strip=True):
            return True

    # Field placed inside a label
    parent_label = field.find_parent("label")
    if parent_label and parent_label.get_text(" ", strip=True):
        return True

    # ARIA naming
    if field.get("aria-label", "").strip():
        return True

    if get_referenced_text(field, soup):
        return True

    return False


def add_finding(findings, category, issue, element,
                wcag, confidence, severity,
                status="potential", manual_review=False):

    number = len(findings) + 1

    findings.append({
        "finding_id": f"{category}-{number:03d}",
        "category": category,
        "issue": issue,
        "html_evidence": get_element_evidence(element),
        "wcag_criterion": wcag,
        "confidence": confidence,
        "severity": severity,
        "status": status,
        "manual_review_required": manual_review
    })


def scan_html(html):
    soup = BeautifulSoup(html, "html.parser")
    findings = []

    # 1. Images without alt attribute
    for img in soup.find_all("img"):

        if not img.has_attr("alt"):
            add_finding(
                findings,
                "IMAGE",
                "Image is missing an alt attribute",
                img,
                "1.1.1",
                "High",
                "High",
                "potential",
                True
            )

        elif img.get("alt") == "":
            # Empty alt may be correct for decorative images.
            add_finding(
                findings,
                "IMAGE",
                "Image has empty alt text; verify decorative intent",
                img,
                "1.1.1",
                "Medium",
                "Medium",
                "manual_review",
                True
            )

    # 2. Buttons without an accessible name
    for button in soup.find_all("button"):

        if not has_accessible_name(button, soup):
            add_finding(
                findings,
                "BUTTON",
                "Button may be missing an accessible name",
                button,
                "4.1.2",
                "High",
                "High",
                "potential",
                True
            )

    # 3. Links without an accessible name
    for link in soup.find_all("a", href=True):

        if not has_accessible_name(link, soup):
            add_finding(
                findings,
                "LINK",
                "Link may be missing an accessible name",
                link,
                "4.1.2",
                "High",
                "High",
                "potential",
                True
            )

    # 4. Form fields without associated labels
    for field in soup.find_all(["input", "textarea", "select"]):

        field_type = field.get("type", "").lower()

        # These input types do not use ordinary form labels
        if field_type in [
            "hidden", "submit", "button",
            "reset", "image"
        ]:
            continue

        if not has_form_label(field, soup):
            add_finding(
                findings,
                "FORM",
                "Form field may be missing an accessible label",
                field,
                "3.3.2",
                "High",
                "High",
                "potential",
                True
            )

    # 5. Missing page language
    html_tag = soup.find("html")

    if html_tag and not html_tag.get("lang"):
        add_finding(
            findings,
            "LANGUAGE",
            "HTML page is missing a language declaration",
            html_tag,
            "3.1.1",
            "High",
            "Medium",
            "potential",
            False
        )

    return findings


def group_findings(findings):
    """Group repeated findings without losing occurrence counts."""

    groups = {}

    for finding in findings:

        # Group findings with the same category, issue,
        # WCAG criterion and status.
        key = (
            finding["category"],
            finding["issue"],
            finding["wcag_criterion"],
            finding["status"]
        )

        if key not in groups:
            groups[key] = {
                "category": finding["category"],
                "issue": finding["issue"],
                "wcag_criterion": finding["wcag_criterion"],
                "confidence": finding["confidence"],
                "status": finding["status"],
                "manual_review_required": False,
                "occurrence_count": 0,
                "evidence_samples": []
            }

        group = groups[key]

        group["occurrence_count"] += 1

        if finding["manual_review_required"]:
            group["manual_review_required"] = True

        # Keep a maximum of 3 HTML examples per group.
        if len(group["evidence_samples"]) < 3:
            group["evidence_samples"].append(
                finding["html_evidence"]
            )

    grouped_findings = []

    for group in groups.values():

        # Generate a repeatable ID for this issue type.
        unique_text = "|".join([
            group["category"],
            group["issue"],
            group["wcag_criterion"],
            group["status"]
        ])

        unique_hash = hashlib.sha1(
            unique_text.encode("utf-8")
        ).hexdigest()[:8]

        grouped_findings.append({
            "finding_id": (
                f'{group["category"]}-{unique_hash}'
            ),
            "category": group["category"],
            "issue": group["issue"],
            "wcag_criterion": group["wcag_criterion"],
            "confidence": group["confidence"],
            "severity": "unassessed",
            "status": group["status"],
            "manual_review_required":
                group["manual_review_required"],
            "occurrence_count": group["occurrence_count"],
            "html_evidence":
                group["evidence_samples"][0],
            "evidence_samples":
                group["evidence_samples"]
        })

    return grouped_findings


def classify_severity(finding):
    """
    Assign a consistent preliminary severity based on
    the type of finding.

    This is a screening rule, not a confirmed WCAG failure.
    """

    issue = finding["issue"].lower()
    category = finding["category"]

    if category == "IMAGE":
        if "missing an alt attribute" in issue:
            return "High"

        if "empty alt text" in issue:
            return "Medium"

    if category == "BUTTON":
        return "High"

    if category == "LINK":
        return "Medium"

    if category == "FORM":
        return "High"

    if category == "LANGUAGE":
        return "Medium"

    return "Low"


def calculate_accessibility_score(findings):

    deductions = {
        "Critical": 20,
        "High": 10,
        "Medium": 5,
        "Low": 2
    }

    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    total_deduction = 0

    for finding in findings:

        # Only confirmed findings affect the score.
        if finding["status"] != "confirmed":
            continue

        severity = finding["severity"]

        if severity in deductions:

            counts[severity] += 1
            total_deduction += deductions[severity]

    score = max(0, 100 - total_deduction)

    # Determine whether the score is provisional.
    pending_findings = [
        finding for finding in findings
        if finding["status"] in [
            "potential",
            "manual_review"
        ]
    ]

    score_status = (
        "provisional" if pending_findings
        else "finalized"
    )

    # Grade calculation
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    return {
        "accessibility_score": score,
        "grade": grade,
        "score_status": score_status,
        "scoring_basis": "confirmed_unique_findings_only",
        "severity_counts": counts,
        "total_deduction": total_deduction,
        "explanation": (
            "The score is provisional because some findings "
            "still require verification."
            if score_status == "provisional"
            else "The score is calculated from the confirmed "
                 "unique findings in this audit."
        )
    }


@app.post("/audit")
def audit(request: AuditRequest):

    url = str(request.url)
    parsed = urlparse(url)

    # Basic public URL validation for this prototype.
    if parsed.scheme not in ["http", "https"]:
        return {"error": "Only HTTP and HTTPS URLs are supported."}

    if not parsed.hostname:
        return {"error": "Invalid website hostname."}

    try:
        addresses = socket.getaddrinfo(
            parsed.hostname, None
        )

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return {
                    "error": "Private or non-public addresses are not allowed."
                }

        response = requests.get(
            url,
            timeout=10,
            allow_redirects=False,
            headers={"User-Agent": "AccessAble-Audit/1.0"}
        )

        if 300 <= response.status_code < 400:
            return {
                "error": "Website redirected. Please provide its final public URL."
            }

        response.raise_for_status()

        content_type = response.headers.get(
            "Content-Type", ""
        )

        if "text/html" not in content_type.lower():
            return {
                "error": "The provided URL did not return HTML content."
            }

        if len(response.content) > 2_000_000:
            return {
                "error": "The webpage is too large to scan."
            }

        
        raw_findings = scan_html(response.text)

        grouped_findings = group_findings(raw_findings)

        # Assign preliminary severity to every grouped finding
        for finding in grouped_findings:
            finding["severity"] = classify_severity(finding)

        # Calculate accessibility score
        score_result = calculate_accessibility_score(
            grouped_findings
        )

        total_occurrences = sum(
            item["occurrence_count"]
            for item in grouped_findings
        )

        manual_review_count = sum(
            item["occurrence_count"]
            for item in grouped_findings
            if item["manual_review_required"]
        )

        potential_count = sum(
            item["occurrence_count"]
            for item in grouped_findings
            if item["status"] == "potential"
        )

        
        return {
            "website_url": url,
            "scanner": "AccessAble HTML Scanner",
            "scan_status": "completed",

            "summary": {
                "total_occurrences": total_occurrences,
                "unique_findings": len(grouped_findings),
                "potential_count": potential_count,
                "manual_review_count": manual_review_count,
                "confirmed_count": sum(
                    1 for item in grouped_findings
                    if item["status"] == "confirmed"
                ),
                "false_positive_count": sum(
                    1 for item in grouped_findings
                    if item["status"] == "false_positive"
                )
            },

            "accessibility_score": score_result,

            "findings": grouped_findings,

            "limitations": [
                "Only retrieved HTML was inspected.",
                "JavaScript-rendered content may not be included.",
                "Keyboard navigation was not tested.",
                "Screen-reader behavior was not tested.",
                "Visual color contrast was not tested."
            ]
        }



    except requests.RequestException as e:
        return {
            "error": f"Could not retrieve website: {str(e)}"
        }

    except Exception as e:
        return {
            "error": f"Audit failed: {str(e)}"
        }





# from fastapi import FastAPI
# from pydantic import BaseModel
# import requests
# from bs4 import BeautifulSoup

# app = FastAPI()

# class AuditRequest(BaseModel):
#     url: str

# @app.post("/audit")
# def audit(request: AuditRequest):

#     findings = []

#     try:
#         html = requests.get(
#             request.url,
#             timeout=10
#         ).text
#     except Exception as e:
#         return {
#             "error": str(e)
#         }
#     soup = BeautifulSoup(html, "html.parser")

#     # Missing alt
#     for img in soup.find_all("img"):
#         if not img.get("alt"):
#             findings.append({
#                 "issue": "Missing Alt Text",
#                 "element": str(img),
#                 "wcag": "1.1.1"
#             })

#     # Missing lang
#     html_tag = soup.find("html")

#     if html_tag and not html_tag.get("lang"):
#         findings.append({
#             "issue": "Missing Language Declaration",
#             "element": "<html>",
#             "wcag": "3.1.1"
#         })

#     # Empty buttons
#     for button in soup.find_all("button"):
#         if not button.get_text(strip=True):
#             findings.append({
#                 "issue": "Button Missing Accessible Name",
#                 "element": str(button),
#                 "wcag": "4.1.2"
#             })

#     # Empty links
#     for link in soup.find_all("a"):
#         if not link.get_text(strip=True):
#             findings.append({
#                 "issue": "Link Missing Accessible Name",
#                 "element": str(link),
#                 "wcag": "2.4.4"
#             })

#     return {
#         "findings": findings,
#         "count": len(findings)
#     }

