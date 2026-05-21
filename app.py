import csv
import io
from flask import Flask, json, make_response, render_template, request, jsonify, render_template_string, session, redirect, url_for
import sqlite3
import hashlib
import secrets
import os
from datetime import datetime
import re

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)  # Generate a random secret key

# Database configuration
DATABASE = 'users.db'

def get_db_connection():
    """Create a database connection with proper configuration"""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row  # Enable column access by name
    return conn

def init_database():
    """Initialize the database with users and scan_history tables"""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        )
    ''')

    # Create scan_history table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scan_history (
            scanid INTEGER PRIMARY KEY AUTOINCREMENT,
            id INTEGER NOT NULL,
            date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            scanlink TEXT NOT NULL,
            resultofscan TEXT NOT NULL,
            details TEXT,
            FOREIGN KEY (id) REFERENCES users(id)
        )
    ''')

    # Create indexes
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_email ON users(email)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_username ON users(username)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_id ON scan_history(id)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_scan_date ON scan_history(date)')

    conn.commit()
    conn.close()
 


def hash_password(password, salt=None):
    """Hash password with salt using SHA-256"""
    if salt is None:
        salt = secrets.token_hex(16)
    
    # Combine password and salt
    password_salt = password + salt
    
    # Hash the combined string
    password_hash = hashlib.sha256(password_salt.encode()).hexdigest()
    
    return password_hash, salt

def verify_password(password, stored_hash, salt):
    """Verify password against stored hash"""
    password_hash, _ = hash_password(password, salt)
    return password_hash == stored_hash

def validate_email(email):
    """Validate email format"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_username(username):
    """Validate username format"""
    # Username should be 3-50 characters (allowing spaces for full names)
    if len(username) < 3 or len(username) > 50:
        return False
    # Allow letters, numbers, spaces, and some special characters
    pattern = r'^[a-zA-Z0-9\s\-_.]+$'
    return re.match(pattern, username) is not None

@app.route('/')
def index():
    """Serve the main login/signup page"""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    
    return render_template('login.html')

@app.route('/signup', methods=['POST'])
def signup():
    """Handle user signup"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        username = data.get('username', '').strip()
        email = data.get('email', '').strip().lower()
        password = data.get('password', '')
        
        # Validation
        if not username or not email or not password:
            return jsonify({'error': 'All fields are required'}), 400
        
        if not validate_username(username):
            return jsonify({'error': 'Username must be 3-50 characters long and contain only letters, numbers, spaces, hyphens, underscores, and periods'}), 400
        
        if not validate_email(email):
            return jsonify({'error': 'Invalid email format'}), 400
        
        if len(password) < 6:
            return jsonify({'error': 'Password must be at least 6 characters long'}), 400
        
        # Hash password
        password_hash, salt = hash_password(password)
        
        # Database operations
        conn = get_db_connection()
        cursor = conn.cursor()
        
        try:
            # Check if user already exists
            cursor.execute('SELECT id FROM users WHERE email = ? OR username = ?', (email, username))
            if cursor.fetchone():
                return jsonify({'error': 'User with this email or username already exists'}), 409
            
            # Insert new user using parameterized query (prevents SQL injection)
            cursor.execute('''
                INSERT INTO users (username, email, password_hash, salt)
                VALUES (?, ?, ?, ?)
            ''', (username, email, password_hash, salt))
            
            conn.commit()
            return jsonify({'message': 'User created successfully'}), 201
            
        except sqlite3.IntegrityError:
            return jsonify({'error': 'User with this email or username already exists'}), 409
        
        finally:
            conn.close()
    
    except Exception as e:
        print(f"Signup error: {str(e)}")  # Log the error for debugging
        return jsonify({'error': 'Internal server error'}), 500

@app.route('/login', methods=['POST'])
def login():
    """Handle user login"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        email = data.get('email', '').strip().lower()
        password = data.get('password', '')
        
        # Validation
        if not email or not password:
            return jsonify({'error': 'Email and password are required'}), 400
        
        if not validate_email(email):
            return jsonify({'error': 'Invalid email format'}), 400
        
        # Database operations
        conn = get_db_connection()
        cursor = conn.cursor()
        
        try:
            # Get user from database using parameterized query
            cursor.execute('''
                SELECT id, username, email, password_hash, salt
                FROM users WHERE email = ?
            ''', (email,))
            
            user = cursor.fetchone()
            
            if not user:
                return jsonify({'error': 'Invalid email or password'}), 401
            
            # Verify password
            if not verify_password(password, user['password_hash'], user['salt']):
                return jsonify({'error': 'Invalid email or password'}), 401
            
            # Update last login
            cursor.execute('''
                UPDATE users SET last_login = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (user['id'],))
            conn.commit()
            
            # Set session
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['email'] = user['email']
            
            return jsonify({
                'message': 'Login successful',
                'user': {
                    'id': user['id'],
                    'username': user['username'],
                    'email': user['email']
                }
            }), 200
            
        finally:
            conn.close()
    
    except Exception as e:
        print(f"Login error: {str(e)}")  # Log the error for debugging
        return jsonify({'error': 'Internal server error'}), 500

@app.route('/dashboard')
def dashboard():
    """Dashboard page for logged-in users"""
    if 'user_id' not in session:
        return redirect(url_for('index'))
    return render_template('dashboard.html')
    
    

@app.route('/logout')
def logout():
    """Handle user logout"""
    session.clear()
    return redirect(url_for('index'))

@app.route('/api/users')
def get_users():
    """API endpoint to get all users (for testing purposes)"""
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute('''
            SELECT id, username, email, created_at, last_login
            FROM users ORDER BY created_at DESC
        ''')
        users = cursor.fetchall()
        
        users_list = []
        for user in users:
            users_list.append({
                'id': user['id'],
                'username': user['username'],
                'email': user['email'],
                'created_at': user['created_at'],
                'last_login': user['last_login']
            })
        
        return jsonify({'users': users_list}), 200
        
    finally:
        conn.close()

@app.route('/store_scan', methods=['POST'])
def store_scan():
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400

    user_id = session['user_id']
    url = data.get('url')
    prediction = data.get('prediction')
    confidence = data.get('confidence')
    risk_factors = data.get('risk_factors', '')

    if not url or not prediction:
        return jsonify({'error': 'Missing scan info'}), 400

    details = f"Confidence: {confidence}% | Risk Factors: {risk_factors}"

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO scan_history (id, scanlink, resultofscan, details)
        VALUES (?, ?, ?, ?)
    ''', (user_id, url, prediction, details))
    conn.commit()
    conn.close()

    return jsonify({'status': 'success'}), 200

# Add this route to your app.py file
@app.route('/analytics')
def analytics():
    """Display Dataset Analytics and EDA for the Data Science Project"""
    if 'user_id' not in session:
        return redirect(url_for('index'))
    return render_template('analytics.html')

@app.route('/scan_history')
def scan_history():
    """Display scan history for logged-in users"""
    if 'user_id' not in session:
        return redirect(url_for('index'))
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        # Get scan history for the current user
        cursor.execute('''
            SELECT scanid, date, scanlink, resultofscan, details
            FROM scan_history 
            WHERE id = ?
            ORDER BY date DESC
        ''', (session['user_id'],))
        
        scans = cursor.fetchall()
        
        # Convert to list of dictionaries for easier template handling
        scans_list = []
        for scan in scans:
            scans_list.append({
                'scanid': scan['scanid'],
                'date': scan['date'],
                'scanlink': scan['scanlink'],
                'resultofscan': scan['resultofscan'],
                'details': scan['details']
            })
        
        return render_template('scan_history.html', scans=scans_list)
        
    except Exception as e:
        print(f"Scan history error: {str(e)}")
        return render_template('scan_history.html', scans=[])
        
    finally:
        conn.close()

@app.route('/settings')
def settings():
    """Settings page for logged-in users"""
    if 'user_id' not in session:
        return redirect(url_for('index'))
    
    # Get user data
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute('''
            SELECT username, email, created_at, last_login
            FROM users WHERE id = ?
        ''', (session['user_id'],))
        
        user = cursor.fetchone()
        
        if user:
            user_data = {
                'username': user['username'],
                'email': user['email'],
                'created_at': user['created_at'],
                'last_login': user['last_login']
            }
        else:
            user_data = {}
        
        return render_template('settings.html', user=user_data)
        
    except Exception as e:
        print(f"Settings error: {str(e)}")
        return render_template('settings.html', user={})
        
    finally:
        conn.close()

@app.route('/change_password', methods=['POST'])
def change_password():
    """Handle password change"""
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        current_password = data.get('currentPassword', '')
        new_password = data.get('newPassword', '')
        confirm_password = data.get('confirmPassword', '')
        
        # Validation
        if not current_password or not new_password or not confirm_password:
            return jsonify({'error': 'All fields are required'}), 400
        
        if new_password != confirm_password:
            return jsonify({'error': 'New passwords do not match'}), 400
        
        if len(new_password) < 6:
            return jsonify({'error': 'New password must be at least 6 characters long'}), 400
        
        # Get current user data
        conn = get_db_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                SELECT password_hash, salt FROM users WHERE id = ?
            ''', (session['user_id'],))
            
            user = cursor.fetchone()
            
            if not user:
                return jsonify({'error': 'User not found'}), 404
            
            # Verify current password
            if not verify_password(current_password, user['password_hash'], user['salt']):
                return jsonify({'error': 'Current password is incorrect'}), 401
            
            # Hash new password
            new_password_hash, new_salt = hash_password(new_password)
            
            # Update password
            cursor.execute('''
                UPDATE users SET password_hash = ?, salt = ?
                WHERE id = ?
            ''', (new_password_hash, new_salt, session['user_id']))
            
            conn.commit()
            
            return jsonify({'message': 'Password updated successfully'}), 200
            
        finally:
            conn.close()
    
    except Exception as e:
        print(f"Password change error: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500

@app.route('/download_scan_history')
def download_scan_history():
    """Download scan history as CSV"""
    if 'user_id' not in session:
        return redirect(url_for('index'))
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        # Get scan history for the current user
        cursor.execute('''
            SELECT scanid, date, scanlink, resultofscan, details
            FROM scan_history 
            WHERE id = ?
            ORDER BY date DESC
        ''', (session['user_id'],))
        
        scans = cursor.fetchall()
        
        # Create CSV content
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Write header
        writer.writerow(['Scan ID', 'Date', 'URL', 'Result', 'Details'])
        
        # Write data
        for scan in scans:
            writer.writerow([
                scan['scanid'],
                scan['date'],
                scan['scanlink'],
                scan['resultofscan'],
                scan['details'] if scan['details'] else ''
            ])
        
        # Create response
        response = make_response(output.getvalue())
        response.headers['Content-Type'] = 'text/csv'
        response.headers['Content-Disposition'] = f'attachment; filename=scan_history_{session["username"]}.csv'
        
        return response
        
    except Exception as e:
        print(f"Download scan history error: {str(e)}")
        return jsonify({'error': 'Failed to download scan history'}), 500
        
    finally:
        conn.close()

@app.route('/export_account_data')
def export_account_data():
    """Export account data as JSON (privacy compliance)"""
    if 'user_id' not in session:
        return redirect(url_for('index'))
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        # Get user data
        cursor.execute('''
            SELECT username, email, created_at, last_login
            FROM users WHERE id = ?
        ''', (session['user_id'],))
        
        user = cursor.fetchone()
        
        # Get scan history
        cursor.execute('''
            SELECT scanid, date, scanlink, resultofscan, details
            FROM scan_history 
            WHERE id = ?
            ORDER BY date DESC
        ''', (session['user_id'],))
        
        scans = cursor.fetchall()
        
        # Prepare data for export
        export_data = {
            'user_info': {
                'username': user['username'],
                'email': user['email'],
                'account_created': user['created_at'],
                'last_login': user['last_login']
            },
            'scan_history': []
        }
        
        for scan in scans:
            export_data['scan_history'].append({
                'scan_id': scan['scanid'],
                'date': scan['date'],
                'url': scan['scanlink'],
                'result': scan['resultofscan'],
                'details': scan['details'] if scan['details'] else ''
            })
        
        export_data['export_info'] = {
            'exported_at': datetime.now().isoformat(),
            'total_scans': len(scans)
        }
        
        # Create JSON response
        response = make_response(json.dumps(export_data, indent=2))
        response.headers['Content-Type'] = 'application/json'
        response.headers['Content-Disposition'] = f'attachment; filename=account_data_{session["username"]}.json'
        
        return response
        
    except Exception as e:
        print(f"Export account data error: {str(e)}")
        return jsonify({'error': 'Failed to export account data'}), 500
        
    finally:
        conn.close()

@app.route('/delete_account', methods=['POST'])
def delete_account():
    """Delete user account (optional feature)"""
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        password = data.get('password', '')
        
        if not password:
            return jsonify({'error': 'Password is required'}), 400
        
        # Get current user data
        conn = get_db_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                SELECT password_hash, salt FROM users WHERE id = ?
            ''', (session['user_id'],))
            
            user = cursor.fetchone()
            
            if not user:
                return jsonify({'error': 'User not found'}), 404
            
            # Verify password
            if not verify_password(password, user['password_hash'], user['salt']):
                return jsonify({'error': 'Password is incorrect'}), 401
            
            # Delete scan history first (foreign key constraint)
            cursor.execute('DELETE FROM scan_history WHERE id = ?', (session['user_id'],))
            
            # Delete user account
            cursor.execute('DELETE FROM users WHERE id = ?', (session['user_id'],))
            
            conn.commit()
            
            # Clear session
            session.clear()
            
            return jsonify({'message': 'Account deleted successfully'}), 200
            
        finally:
            conn.close()
    
    except Exception as e:
        print(f"Delete account error: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500

@app.route('/api/dashboard_stats')
def dashboard_stats():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    user_id = session['user_id']
    conn = get_db_connection()
    cursor = conn.cursor()

    # Total scans
    cursor.execute("SELECT COUNT(*) FROM scan_history WHERE id = ?", (user_id,))
    total_scans = cursor.fetchone()[0]

    # Threats detected (e.g. 'Malicious' or 'Suspicious')
    cursor.execute("SELECT COUNT(*) FROM scan_history WHERE id = ? AND resultofscan IN ('Phishing', 'Suspicious')", (user_id,))
    total_threats = cursor.fetchone()[0]

    # Safe links
    cursor.execute("SELECT COUNT(*) FROM scan_history WHERE id = ? AND resultofscan = 'Legitimate'", (user_id,))
    safe_links = cursor.fetchone()[0]

    # Blocked today
    cursor.execute("""
        SELECT COUNT(*) FROM scan_history 
        WHERE id = ? 
        AND resultofscan = 'Phishing' 
        AND DATE(date) = DATE('now', 'localtime')
    """, (user_id,))
    blocked_today = cursor.fetchone()[0]

    conn.close()

    return jsonify({
        'total_scans': total_scans,
        'total_threats': total_threats,
        'safe_links': safe_links,
        'blocked_today': blocked_today
    })
@app.route('/api/chart_data')
def chart_data():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    user_id = session['user_id']
    conn = get_db_connection()
    cursor = conn.cursor()

    # Daily stats (last 7 days)
    cursor.execute("""
        SELECT DATE(date) as scan_date, 
               COUNT(CASE WHEN resultofscan = 'Phishing' THEN 1 END) as phishing,
               COUNT(CASE WHEN resultofscan = 'Legitimate' THEN 1 END) as legitimate
        FROM scan_history 
        WHERE id = ? AND date >= DATE('now', '-6 days')
        GROUP BY DATE(date)
        ORDER BY scan_date
    """, (user_id,))
    daily_stats = cursor.fetchall()

    # Scan results distribution
    cursor.execute("""
        SELECT resultofscan, COUNT(*) as count
        FROM scan_history 
        WHERE id = ?
        GROUP BY resultofscan
    """, (user_id,))
    distribution = cursor.fetchall()

    # Recent scans
    cursor.execute("""
        SELECT scanlink, resultofscan, details, 
               datetime(date, 'localtime') as scan_time
        FROM scan_history 
        WHERE id = ?
        ORDER BY date DESC
        LIMIT 10
    """, (user_id,))
    recent_scans = cursor.fetchall()

    conn.close()

    return jsonify({
        'daily_stats': [
            {'date': row[0], 'phishing': row[1], 'legitimate': row[2]} for row in daily_stats
        ],
        'distribution': [
            {'category': row[0], 'count': row[1]} for row in distribution
        ],
        'recent_scans': [
            {'url': row[0], 'result': row[1], 'details': row[2], 'scan_time': row[3]} for row in recent_scans
        ]
    })


if __name__ == '__main__':
    # Initialize database
    init_database()
    
    # Run the app
    app.run(debug=True, host='0.0.0.0', port=8000)