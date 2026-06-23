import os
import sqlite3
import subprocess
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
# VULNERABILITY: Insecure CORS wildcard configuration
CORS(app, resources={r"/*": {"origins": "*"}})

# VULNERABILITY: Hardcoded Gemini API Key
GEMINI_API_KEY = "AIzaSyD_FakeGeminiKeyForTesting1234567"
# VULNERABILITY: Hardcoded generic secret/password
DATABASE_SECRET = "super_secret_db_password_987654321"

@app.route("/ping")
def ping():
    ip = request.args.get("ip", "127.0.0.1")
    # VULNERABILITY: Command Injection (os.system with dynamic input)
    os.system("ping -c 1 " + ip)
    return "Pong"

@app.route("/execute")
def execute_cmd():
    cmd = request.args.get("cmd")
    # VULNERABILITY: Use of unsafe built-in eval()
    result = eval(cmd)
    return str(result)

@app.route("/login")
def login():
    username = request.args.get("username")
    password = request.args.get("password")
    
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    
    # VULNERABILITY: SQL Injection via dynamic query string formatting
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    user = cursor.fetchone()
    
    # VULNERABILITY: Unsafe use of hardcoded temp folder
    with open("/tmp/login_attempts.log", "a") as f:
        f.write(f"Login attempted: {username}\n")
        
    if user:
        return jsonify({"status": "success"})
    return jsonify({"status": "fail"})

if __name__ == "__main__":
    # VULNERABILITY: Flask debug mode enabled in production
    app.run(debug=True)
