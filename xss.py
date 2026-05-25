from flask import Flask, request, render_template_string, make_response
import html as html_mod

app = Flask(__name__)

TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>XSS Prevention Demo</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: monospace; padding: 40px; max-width: 1000px; margin: 0 auto; }
    h1 { font-size: 1.3rem; border-bottom: 1px solid #000; padding-bottom: 10px; margin-bottom: 8px; }
    .subtitle { font-size: 0.75rem; opacity: 0.5; margin-bottom: 30px; }
    .layout { display: grid; grid-template-columns: 1fr 1px 320px; gap: 32px; }
    .left h2, .right h2 { font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 14px; }
    input[type="text"] { width: 100%; padding: 9px; font-family: monospace; font-size: 0.95rem; border: 1px solid #000; outline: none; margin-bottom: 12px; }
    button { padding: 8px 18px; font-family: monospace; font-size: 0.85rem; border: 1px solid #000; background: #000; color: #fff; cursor: pointer; }
    .output-label { font-size: 0.7rem; opacity: 0.45; text-transform: uppercase; letter-spacing: 0.06em; margin-top: 20px; margin-bottom: 6px; }
    .output { font-size: 2rem; font-weight: bold; min-height: 64px; word-break: break-all; border: 1px dashed #ccc; padding: 10px; }
    .method-status { font-size: 0.72rem; margin-top: 10px; opacity: 0.6; min-height: 16px; }
    .divider { background: #000; }
    .options-list { list-style: none; }
    .options-list li { margin-bottom: 10px; border: 1px solid #ddd; padding: 10px 12px; cursor: pointer; user-select: none; }
    .options-list li:hover { border-color: #000; }
    .options-list li.selected { border-color: #000; background: #f7f7f7; }
    .options-list li input[type="radio"] { margin-right: 8px; accent-color: #000; cursor: pointer; }
    .option-name { font-size: 0.85rem; font-weight: bold; }
    .option-desc { font-size: 0.72rem; opacity: 0.55; margin-top: 3px; padding-left: 22px; }
  </style>
</head>
<body>

<h1>XSS Prevention Demo</h1>
<p class="subtitle">Select a method, type input, click Render. Everything is processed server-side.</p>

<form method="POST" action="/">
<div class="layout">

  <div class="left">
    <h2>Input</h2>
    <input type="text" name="input" value="{{ input_value | e }}" placeholder='Try: &lt;img src=x onerror=alert(1)&gt;' />
    <button type="submit">Render</button>

    <div class="output-label">Output</div>
    <div class="output">{{ output | safe }}</div>
    <div class="method-status">{{ status_msg }}</div>
  </div>

  <div class="divider"></div>

  <div class="right">
    <h2>Prevention Method</h2>
    <ul class="options-list">
      {% for key, label, desc in options %}
      <li class="{{ 'selected' if selected == key else '' }}">
        <label>
          <input type="radio" name="method" value="{{ key }}" {{ 'checked' if selected == key else '' }}>
          <span class="option-name">{{ label }}</span>
        </label>
        <div class="option-desc">{{ desc }}</div>
      </li>
      {% endfor %}
    </ul>
  </div>

</div>
</form>

</body>
</html>
"""

OPTIONS = [
    ("none",      "None (Vulnerable)",        "Renders raw input via innerHTML — injected scripts execute."),
    ("textnode",  "DOM Text Node",            "createTextNode() equivalent — input escaped and shown as plain text."),
    ("escape",    "HTML Character Escaping",  "Converts < > & \" ' into HTML entities — tags shown literally."),
    ("csp",       "Content Security Policy",  "Flask sets CSP header (script-src 'none') — scripts blocked by browser even if injected via innerHTML."),
    ("sanitize",  "HTML Sanitization",        "Strips all tags except <b> <i> <u>. Removes all on* event attributes."),
    ("encodeuri", "URL Encoding",             "Percent-encodes special characters — safe for URL contexts."),
    ("innertext", "innerText Assignment",     "Equivalent to innerText — input treated as text, never parsed as HTML."),
]

VALID = {k for k, _, _ in OPTIONS}

import re

def do_sanitize(s):
    s = re.sub(r'on\w+\s*=\s*("[^"]*"|\'[^\']*\'|[^\s>]*)', '', s, flags=re.IGNORECASE)
    s = re.sub(r'<(?!/?(b|i|u)\b)[^>]*>', '', s, flags=re.IGNORECASE)
    return s

def process(method, raw):
    """Return (html_to_render, status_message)"""
    if method == "none":
        # Dangerous: rendered as-is in the template with | safe
        return raw, "innerHTML — no protection (vulnerable)."

    elif method == "textnode":
        return html_mod.escape(raw), "Escaped server-side — rendered as plain text, tags never parsed."

    elif method == "escape":
        return html_mod.escape(raw), "HTML entities — < > & \" ' converted, tags shown literally."

    elif method == "csp":
        # Still vulnerable to HTML injection — the CSP header stops scripts from running
        return raw, "CSP header active (script-src 'none') — inline scripts blocked by browser. Open DevTools console to confirm."

    elif method == "sanitize":
        return do_sanitize(raw), "Sanitized — only <b><i><u> tags kept, all event attributes stripped."

    elif method == "encodeuri":
        import urllib.parse
        return html_mod.escape(urllib.parse.quote(raw)), "URL encoded — special characters percent-encoded."

    elif method == "innertext":
        return html_mod.escape(raw), "innerText equivalent — input treated as plain text by the browser."

    return "", ""

@app.route("/", methods=["GET", "POST"])
def index():
    method = "none"
    input_value = ""
    output = ""
    status_msg = ""

    if request.method == "POST":
        method = request.form.get("method", "none")
        input_value = request.form.get("input", "")
        if method not in VALID:
            method = "none"
        output, status_msg = process(method, input_value)

    resp = make_response(render_template_string(
        TEMPLATE,
        options=OPTIONS,
        selected=method,
        input_value=input_value,
        output=output,
        status_msg=status_msg,
    ))

    if method == "csp":
        resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'none'; style-src 'unsafe-inline'"

    return resp

if __name__ == "__main__":
    app.run(debug=True)
