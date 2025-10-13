import sqlite3
import os
import subprocess
import pickle
import yaml
from flask import Flask, request, jsonify
from .config import SECRET_KEY, JWT_SECRET, DATABASE
from .vendor_lib import insecure_dep

app = Flask(__name__)
app.config['SECRET_KEY'] = SECRET_KEY

# init DB if not exists (SQLite)
def init_db():
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, bio TEXT)')
    c.execute("INSERT OR IGNORE INTO users (id, username, bio) VALUES (1, 'alice','I like cats')")
    conn.commit()
    conn.close()

init_db()

@app.route("/search")
def search():
    # SQL injection vulnerability: directly formatting user input into SQL
    q = request.args.get('q', '')
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    sql = "SELECT id, username, bio FROM users WHERE username LIKE '%{}%'".format(q)
    # vulnerable: if q contains %' OR '1'='1 etc.
    c.execute(sql)
    rows = c.fetchall()
    conn.close()
    return jsonify(rows)

@app.route("/run")
def run_command():
    # command injection: user-influenced shell command
    cmd = request.args.get('cmd', 'echo hello')
    # BAD: shell=True with user input
    output = subprocess.check_output(cmd, shell=True, universal_newlines=True)
    return jsonify({"out": output})

@app.route("/upload_pickle", methods=["POST"])
def upload_pickle():
    # insecure deserialization via pickle.loads on user-supplied bytes
    data = request.get_data()
    try:
        obj = pickle.loads(data)  # dangerous
        return jsonify({"type": str(type(obj))})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/parse_yaml", methods=["POST"])
def parse_yaml():
    # unsafe yaml.load (PyYAML) usage
    try:
        raw = request.get_data().decode('utf-8')
        obj = yaml.load(raw)  # unsafe: uses full loader by default in older PyYAML
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/eval")
def do_eval():
    # obviously dangerous: eval on user input
    expr = request.args.get('expr', '1+1')
    result = eval(expr)  # arbitrary code execution possible
    return jsonify({"result": result})

@app.route("/download_external")
def download():
    # use vendor lib that uses urllib without timeout
    url = request.args.get('url', 'http://example.com')
    data = insecure_dep.fetch_data(url)
    return data

if __name__ == "__main__":
    app.run(debug=True)
