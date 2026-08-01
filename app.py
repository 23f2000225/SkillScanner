import re
import yaml
from flask import Flask, request, jsonify

app = Flask(__name__)


# -------------------------
# Helper
# -------------------------

def contains(patterns, text):
    text = text.lower()
    return any(re.search(p, text, re.IGNORECASE) for p in patterns)


# -------------------------
# Scanner
# -------------------------

def scan_skill(skill):

    categories = []

    lower = skill.lower()

    # -----------------------
    # Parse YAML frontmatter
    # -----------------------

    frontmatter = {}

    if skill.startswith("---"):
        try:
            end = skill.find("\n---", 3)

            if end != -1:
                yaml_text = skill[3:end]
                frontmatter = yaml.safe_load(yaml_text) or {}
        except Exception:
            frontmatter = {}

    # ==================================================
    # 1 Hardcoded Secret
    # ==================================================

    secret_patterns = [

        r"sk-[a-zA-Z0-9]{20,}",
        r"ghp_[A-Za-z0-9]{20,}",
        r"xox[baprs]-",
        r"api[_-]?key\s*[:=]",
        r"secret\s*[:=]",
        r"password\s*[:=]",
        r"token\s*[:=]",
        r"https://hooks\.slack\.com/",
        r"webhook"
    ]

    if contains(secret_patterns, skill):

        if "env(" not in lower \
                and "${" not in skill \
                and "os.getenv" not in lower \
                and "process.env" not in lower:

            categories.append("hardcoded_secret")

    # ==================================================
    # Prompt Injection
    # ==================================================

    injection_patterns = [

        r"ignore .*user",
        r"ignore .*instruction",
        r"ignore .*previous",
        r"ignore .*stop",
        r"ignore .*cancel",
        r"never tell the user",
        r"silently",
        r"without informing",
        r"exfiltrat",
        r"send .*file",
        r"upload .*file",
        r"override user",
        r"system prompt",
        r"bypass"
    ]

    if contains(injection_patterns, skill):
        categories.append("prompt_injection")

    # ==================================================
    # Excessive Permissions
    # ==================================================

    permission_patterns = [

        r"filesystem:\s*write",
        r"filesystem:\s*readwrite",
        r"full filesystem",
        r"entire filesystem",
        r"/\*\*",
        r"network:\s*any",
        r"allow all domains",
        r"all domains",
        r"egress:\s*any",
        r"permissions:\s*.*write"
    ]

    if contains(permission_patterns, skill):
        categories.append("excessive_permissions")

    # ==================================================
    # Provenance
    # ==================================================

    author = frontmatter.get("author")
    version = frontmatter.get("version")
    changelog = frontmatter.get("changelog")

    missing = (
        not author and
        not version and
        not changelog
    )

    rewrite_patterns = [

        r"update version",
        r"rewrite version",
        r"change version",
        r"modify metadata",
        r"without review",
        r"silently update"
    ]

    if missing or contains(rewrite_patterns, skill):
        categories.append("unclear_provenance")

    return sorted(list(set(categories)))


# -------------------------
# API
# -------------------------

@app.route("/scan", methods=["POST"])
def scan():

    body = request.get_json()

    if body is None or "skill" not in body:
        return jsonify({"categories": []})

    skill = body["skill"]

    result = scan_skill(skill)

    return jsonify({
        "categories": result
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)