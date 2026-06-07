from flask import Flask, request, redirect, session, render_template_string, url_for
from flask_bcrypt import Bcrypt
import sqlite3
import random
import re

app = Flask(__name__)
app.secret_key = "super_secret_key_change_me"

bcrypt = Bcrypt(app)

# ---------------- DATABASE ----------------

def init_db():
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    )
    """)

    conn.commit()
    conn.close()

init_db()

# ---------------- HOME ----------------

@app.route('/')
def home():
    return redirect('/login')

# ---------------- REGISTER ----------------

@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':

        username = request.form['username'].strip()
        password = request.form['password']

        # Input Validation
        if len(username) < 3:
            return "Username must be at least 3 characters."

        if len(password) < 8:
            return "Password must be at least 8 characters."

        if not re.search(r"[A-Z]", password):
            return "Password must contain one uppercase letter."

        if not re.search(r"[a-z]", password):
            return "Password must contain one lowercase letter."

        if not re.search(r"[0-9]", password):
            return "Password must contain one number."

        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
            return "Password must contain one special character."

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        try:
            conn = sqlite3.connect("users.db")
            cur = conn.cursor()

            # SQL Injection Protection
            cur.execute(
                "INSERT INTO users(username,password) VALUES(?,?)",
                (username, hashed_password)
            )

            conn.commit()
            conn.close()

            return redirect('/login')

        except sqlite3.IntegrityError:
            return "Username already exists."

    return render_template_string("""
    <h2>User Registration</h2>

    <form method="POST">
        Username:<br>
        <input type="text" name="username" required><br><br>

        Password:<br>
        <input type="password" name="password" required><br><br>

        <button type="submit">Register</button>
    </form>

    <br>
    <a href="/login">Login Here</a>
    """)

# ---------------- LOGIN ----------------

@app.route('/login', methods=['GET', 'POST'])
def login():

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect("users.db")
        cur = conn.cursor()

        # SQL Injection Protection
        cur.execute(
            "SELECT password FROM users WHERE username=?",
            (username,)
        )

        user = cur.fetchone()
        conn.close()

        if user and bcrypt.check_password_hash(user[0], password):

            # Generate OTP
            otp = str(random.randint(100000, 999999))

            session['otp'] = otp
            session['temp_user'] = username

            print("\n========== OTP ==========")
            print("OTP:", otp)
            print("=========================\n")

            return redirect('/verify-otp')

        return "Invalid Username or Password"

    return render_template_string("""
    <h2>Secure Login</h2>

    <form method="POST">
        Username:<br>
        <input type="text" name="username" required><br><br>

        Password:<br>
        <input type="password" name="password" required><br><br>

        <button type="submit">Login</button>
    </form>

    <br>
    <a href="/register">Create New Account</a>
    """)

# ---------------- OTP VERIFICATION ----------------

@app.route('/verify-otp', methods=['GET', 'POST'])
def verify_otp():

    if request.method == 'POST':

        entered_otp = request.form['otp']

        if entered_otp == session.get('otp'):

            session['user'] = session['temp_user']

            session.pop('otp', None)
            session.pop('temp_user', None)

            return redirect('/dashboard')

        return "Invalid OTP"

    return render_template_string("""
    <h2>Two-Factor Authentication</h2>

    <p>Enter the 6-digit OTP.</p>

    <form method="POST">
        <input type="text" name="otp" required>
        <button type="submit">Verify OTP</button>
    </form>
    """)

# ---------------- DASHBOARD ----------------

@app.route('/dashboard')
def dashboard():

    if 'user' not in session:
        return redirect('/login')

    return render_template_string("""
    <h2>Welcome {{ user }}</h2>

    <p>Login Successful with 2FA Authentication.</p>

    <a href="/logout">Logout</a>
    """, user=session['user'])

# ---------------- LOGOUT ----------------

@app.route('/logout')
def logout():

    session.clear()

    return redirect('/login')

# ---------------- RUN ----------------

if __name__ == '__main__':
    app.run(debug=True)
