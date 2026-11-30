
import os
import dns.resolver
import dkim
import spf

from flask import Flask, render_template, request
from email.parser import BytesParser
from email import policy
from email.utils import parseaddr

app = Flask(__name__)

def get_domain(email):
    address = parseaddr(email)[1]
    return address.split("@")[-1].lower() if "@" in address else ""

def check_email(raw_email, ip, sender, helo):
    msg = BytesParser(policy=policy.default).parsebytes(raw_email)
    domain = get_domain(msg.get("From", ""))

    spf_result = spf.check2(i=ip, s=sender, h=helo)[0]

    try:
        dkim_result = "pass" if dkim.verify(raw_email) else "fail"
    except Exception:
        dkim_result = "error"

    try:
        records = dns.resolver.resolve("_dmarc." + domain, "TXT")
        dmarc_result = "found" if records else "not found"
    except Exception:
        dmarc_result = "not found"

    return {
        "domain": domain,
        "spf": spf_result,
        "dkim": dkim_result,
        "dmarc": dmarc_result
    }

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None

    if request.method == "POST":
        try:
            file = request.files["email_file"]
            raw_email = file.read()

            result = check_email(
                raw_email,
                request.form["ip"],
                request.form["mail_from"],
                request.form["helo"]
            )
        except Exception as e:
            error = str(e)

    return render_template("index.html", result=result, error=error)

if __name__ == "__main__":
    app.run(debug=True)
