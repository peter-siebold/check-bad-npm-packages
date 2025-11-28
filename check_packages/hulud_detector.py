# hulud_detector.py
import os
import hashlib

SHAI_HULUD_BUNDLE_SHA256 = (
    "46faab8ab153fae6e80e7cca38eab363075bb524edd79e42269217a083628f09"
)


def sha256_file(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


# -----------------------------
# Detection: Shai-Hulud 1
# -----------------------------
def detect_hulud1_indicators(project_dir):
    findings = []

    # IOC 1: malicious GH actions workflow
    workflow = os.path.join(
        project_dir, ".github", "workflows", "shai-hulud-workflow.yml"
    )
    if os.path.exists(workflow):
        findings.append(
            {
                "indicator": "malicious_workflow",
                "path": workflow,
                "description": "Shai-Hulud malicious GitHub Actions workflow file found.",
            }
        )

    # IOC 2: malicious bundle.js hash
    for root, _, files in os.walk(project_dir):
        for f in files:
            if f.endswith(".js"):
                fp = os.path.join(root, f)
                digest = sha256_file(fp)
                if digest == SHAI_HULUD_BUNDLE_SHA256:
                    findings.append(
                        {
                            "indicator": "malicious_bundle_hash",
                            "path": fp,
                            "description": "bundle.js matches Shai-Hulud 1 malware hash.",
                        }
                    )

    # IOC 3: suspicious postinstall scripts
    pkg_json = os.path.join(project_dir, "package.json")
    if os.path.exists(pkg_json):
        try:
            import json

            data = json.load(open(pkg_json))
            scripts = data.get("scripts", {})
            for event, cmd in scripts.items():
                if "postinstall" in event or "preinstall" in event:
                    if any(
                        s in cmd
                        for s in ["curl", "wget", "npm publish", "npm version patch"]
                    ):
                        findings.append(
                            {
                                "indicator": "suspicious_install_script",
                                "script": cmd,
                                "description": "Install script contains potentially malicious curl/npm-publish patterns.",
                            }
                        )
        except Exception:
            pass

    return findings


# -----------------------------
# Detection: Shai-Hulud 2
# -----------------------------
def detect_hulud2_indicators(project_dir):
    findings = []

    # IOC 1: setup_bun.js dropper
    suspect = os.path.join(project_dir, "setup_bun.js")
    if os.path.exists(suspect):
        findings.append(
            {
                "indicator": "bun_dropper",
                "path": suspect,
                "description": "setup_bun.js detected (Hulud 2 dropper).",
            }
        )

    # IOC 2: bun_environment.js (10MB+ payload)
    huge = os.path.join(project_dir, "bun_environment.js")
    if os.path.exists(huge) and os.path.getsize(huge) > 5 * 1024 * 1024:
        findings.append(
            {
                "indicator": "bun_environment_payload",
                "path": huge,
                "description": "bun_environment.js is unusually large. Matches Hulud 2 payload behavior.",
            }
        )

    # IOC 3: curl bun.sh installer inside scripts
    pkg_json = os.path.join(project_dir, "package.json")
    if os.path.exists(pkg_json):
        try:
            import json

            data = json.load(open(pkg_json))
            scripts = data.get("scripts", {})
            for event, cmd in scripts.items():
                if "preinstall" in event and "bun.sh/install" in cmd:
                    findings.append(
                        {
                            "indicator": "bun_installer_in_preinstall",
                            "script": cmd,
                            "description": "curl bun.sh installer executed during install (Hulud 2 behavior).",
                        }
                    )
        except Exception:
            pass

    return findings


# Unified API
def detect_all_hulud(project_dir):
    return detect_hulud1_indicators(project_dir) + detect_hulud2_indicators(project_dir)
