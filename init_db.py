import sqlite3

def init():
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    
    # Table for known hackers
    cursor.execute('''CREATE TABLE IF NOT EXISTS blacklisted (id INTEGER PRIMARY KEY, identity TEXT)''')
    
    # Table for security alerts/logs
    cursor.execute('''CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, identity TEXT, reason TEXT)''')
    
    # Add some sample hackers
    hackers = [('hacker@evil.com',), ('scammer@darkweb.org',)]
    cursor.executemany('INSERT OR IGNORE INTO blacklisted (identity) VALUES (?)', hackers)
    
    conn.commit()
    conn.close()
    print("Database initialized!")

if __name__ == "__main__":
    init()