from flask import Flask, request, jsonify, render_template, session, redirect, url_for
import sqlite3

app = Flask(__name__)
app.secret_key = "securin_secret_key"

# --- CONFIGURATION ---
# These are the "Authorized" users
SAFE_USERS = ["admin@securin.com", "analyst@securin.com","dustin@secuerin.com","lucas@securin.com","ajax@securin.com"]

# --- DATABASE LOGIC ---
def log_alert(email, reason):
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    cursor.execute("INSERT INTO alerts (identity, reason) VALUES (?, ?)", (email, reason))
    conn.commit()
    conn.close()

def check_blacklist(email):
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM blacklisted WHERE identity=?", (email,))
    result = cursor.fetchone()
    conn.close()
    return result

# --- SCANNER LOGIC ---
def scan_target(url):
    return {
        "url": url, 
        "vulnerabilities": [{"type": "XSS", "status": True, "details": "Payload detected in parameter"}]
    }

# --- WEB ROUTES ---
@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('username')
        
        # 1. Check if user is a known hacker in DB
        if check_blacklist(email):
            log_alert(email, "Blacklisted User Attempted Login")
            return render_template('blocked.html', reason="Account Blacklisted")

        # 2. Check if user is in our Safe Network
        if email in SAFE_USERS:
            session['user'] = email
            return redirect(url_for('scanner_ui'))
        else:
            # 3. Log unknown intruders
            log_alert(email, "Unauthorized Network Access Attempt")
            return render_template('blocked.html', reason="Access Denied: Not in Safe Network")
            
    return render_template('login.html')

@app.route('/scanner')
def scanner_ui():
    if 'user' not in session: 
        return redirect(url_for('login'))
    return render_template('index.html')

@app.route('/admin/alerts')
def admin_dashboard():
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM alerts ORDER BY timestamp DESC")
    alerts = cursor.fetchall()
    conn.close()
    return render_template('admin_alerts.html', alerts=alerts)

# --- API ROUTE ---
@app.route('/api/v1/scan', methods=['POST'])
def api_scan():
    api_key = request.headers.get('X-API-KEY')
    if api_key != "securin_secret_2026":
        return jsonify({"error": "Unauthorized API Access"}), 401

    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({"error": "No URL provided"}), 400

    results = scan_target(data.get('url'))
    return jsonify({"status": "success", "scan_results": results})

if __name__ == '__main__':
    app.run(debug=True)